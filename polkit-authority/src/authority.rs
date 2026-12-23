//! The decision for one question, in the order that stock polkit uses.

use crate::actions::{Action, ActionPool, Actions, Implicit};
use crate::grants::{Grant, Grants};
use crate::process::Process;
use crate::rules::{is_admin, rule_allows, session_default};
use crate::session::{Session, session_of_cgroup};
use authd_policy::username_from_uid;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

pub const ALLOW_INTERACTION: u32 = 1;
/// Ask also when the subject is root.
pub const ALWAYS_CHECK: u32 = 2;

pub type Details = HashMap<String, String>;

pub struct Subject {
    pub uid: u32,
    /// The client's claim about the uid was true when it was checked.
    pub uid_verified: bool,
    /// From the bus credentials of the process, else from the group database.
    pub in_admin_group: bool,
    /// Absent when a bus name has no live process.
    pub process: Option<Arc<Process>>,
    pub bus_name: Option<String>,
}

pub struct Question<'a> {
    pub action_id: &'a str,
    pub subject: &'a Subject,
    pub session: Option<Session>,
    pub flags: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Authorized,
    Challenge(Implicit),
    Refused,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    NotTrusted(&'static str),
    UnknownAction(String),
}

pub struct Authority {
    logind_state: PathBuf,
    pool: Mutex<ActionPool>,
    grants: Mutex<Grants>,
}

impl Authority {
    pub fn new(pool: ActionPool, logind_state: PathBuf) -> Self {
        Self {
            logind_state,
            pool: Mutex::new(pool),
            grants: Mutex::default(),
        }
    }

    pub fn actions(&self) -> Arc<Actions> {
        lock(&self.pool).current()
    }

    pub fn forget_actions(&self) {
        lock(&self.pool).forget();
    }

    pub fn session_of(&self, subject: &Subject) -> Option<Session> {
        session_of_cgroup(&self.logind_state, subject.process.as_ref()?.cgroup())
    }

    /// Decides without interaction and adds the result details that stock returns.
    pub fn decide(
        &self,
        actions: &Actions,
        question: &Question,
        details: &mut Details,
    ) -> Result<Verdict, Refusal> {
        let action = actions
            .get(question.action_id)
            .ok_or_else(|| Refusal::UnknownAction(question.action_id.to_string()))?;
        if question.subject.uid == 0 && question.flags & ALWAYS_CHECK == 0 {
            details.clear();
            return Ok(Verdict::Authorized);
        }
        let implicit = match self.judge(action, question, details) {
            Verdict::Challenge(_) | Verdict::Refused
                if self.is_implied(actions, question, details) =>
            {
                return Ok(Verdict::Authorized);
            }
            Verdict::Challenge(implicit) => implicit,
            decided => return Ok(decided),
        };
        describe_challenge(implicit, details);
        Ok(Verdict::Challenge(implicit))
    }

    fn judge(&self, action: &Action, question: &Question, details: &mut Details) -> Verdict {
        let session = question.session.as_ref();
        if rule_allows(&action.id, question.subject, session) {
            details.insert("polkit.result".into(), Implicit::Yes.name().into());
            return Verdict::Authorized;
        }
        let implicit = session_default(action, session);
        if implicit == Implicit::Yes {
            return Verdict::Authorized;
        }
        if let Some(id) = self.find_grant(&action.id, question) {
            details.insert("polkit.temporary_authorization_id".into(), id);
            return Verdict::Authorized;
        }
        match implicit {
            Implicit::No => Verdict::Refused,
            implicit => Verdict::Challenge(implicit),
        }
    }

    /// Whether another authorized action implies this one. Only one level, as in stock. Without
    /// one, the details of the refused challenges stay in the reply, also as in stock.
    fn is_implied(&self, actions: &Actions, question: &Question, details: &mut Details) -> bool {
        let mut challenges = Vec::new();
        for action in actions
            .values()
            .filter(|action| action.implies.iter().any(|id| id == question.action_id))
        {
            match self.judge(action, question, details) {
                Verdict::Authorized => return true,
                Verdict::Challenge(implicit) => challenges.push(implicit),
                Verdict::Refused => {}
            }
        }
        for implicit in challenges {
            describe_challenge(implicit, details);
        }
        false
    }

    fn find_grant(&self, action_id: &str, question: &Question) -> Option<String> {
        let process = question.subject.process.as_ref()?;
        let session = question.session.as_ref()?;
        lock(&self.grants)
            .find(action_id, process, &session.id, Instant::now())
            .map(str::to_string)
    }

    pub fn add_grant(&self, grant: Grant) -> String {
        lock(&self.grants).add(grant, Instant::now())
    }

    pub fn remove_grant(&self, id: &str) {
        lock(&self.grants).remove(id);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn describe_challenge(implicit: Implicit, details: &mut Details) {
    if implicit.keeps() {
        let key = "polkit.retains_authorization_after_challenge";
        details.insert(key.into(), "1".into());
    }
    details.insert("polkit.result".into(), implicit.name().into());
}

/// Permits a question about the caller's own uid without details. Root and the owners of the
/// action may ask about each subject, and supply the text of the dialog.
pub fn require_trusted_caller(
    actions: &Actions,
    caller_uid: u32,
    question: &Question,
    details: &Details,
) -> Result<(), Refusal> {
    let own_uid = question.subject.uid_verified && question.subject.uid == caller_uid;
    if own_uid && details.is_empty() {
        return Ok(());
    }
    let owners = actions.get(question.action_id).map(|action| &action.owners);
    let is_owner = owners.is_some_and(|owners| owners.iter().any(|o| names_user(o, caller_uid)));
    if caller_uid == 0 || is_owner {
        return Ok(());
    }
    Err(Refusal::NotTrusted(if details.is_empty() {
        "Only trusted callers (e.g. uid 0 or an action owner) can use CheckAuthorization() for \
         subjects belonging to other identities"
    } else {
        "Only trusted callers (e.g. uid 0 or an action owner) can use CheckAuthorization() and \
         pass details"
    }))
}

fn names_user(owner: &str, uid: u32) -> bool {
    let Some(user) = owner.strip_prefix("unix-user:") else {
        return false;
    };
    user.parse() == Ok(uid) || username_from_uid(uid).as_deref() == Some(user)
}

/// The session whose user can answer a dialog for this challenge.
pub fn dialog_operator<'a>(implicit: Implicit, question: &'a Question) -> Option<&'a Session> {
    let session = question.session.as_ref()?;
    let entitled = match implicit {
        Implicit::AuthAdmin { .. } => is_admin(session.uid),
        Implicit::AuthSelf { .. } => session.uid == question.subject.uid,
        Implicit::Yes | Implicit::No => false,
    };
    let can_show = session.local && session.wayland;
    (can_show && entitled).then_some(session)
}

/// The text for the dialog: the caller's message or the message of the action.
pub fn dialog_message(action: &Action, details: &Details) -> String {
    let message = details.get("polkit.message").unwrap_or(&action.message);
    expand_properties(message, details)
}

/// Replaces `$(key)` with the detail of that name. An unknown key stays as it is.
fn expand_properties(message: &str, details: &Details) -> String {
    let mut expanded = String::new();
    let mut rest = message;
    while let Some((before, after)) = rest.split_once("$(") {
        expanded.push_str(before);
        let Some((key, tail)) = after.split_once(')') else {
            return expanded;
        };
        match details.get(key) {
            Some(value) => expanded.push_str(value),
            None => expanded.extend(["$(", key, ")"]),
        }
        rest = tail;
    }
    expanded + rest
}

#[cfg(test)]
mod tests;
