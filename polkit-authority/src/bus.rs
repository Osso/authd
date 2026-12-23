//! `org.freedesktop.PolicyKit1.Authority` on the system bus.

use crate::actions::Implicit;
use crate::authority::{
    ALLOW_INTERACTION, Authority, Details, Question, Refusal, Subject, Verdict, dialog_message,
    dialog_operator, require_trusted_caller,
};
use crate::grants::{Grant, LIFETIME};
use crate::process::{Process, real_uid};
use crate::rules::{has_admin_group, is_admin};
use crate::session::Session;
use authd_protocol::{DaemonRequest, PolkitAnswer, PolkitQuestion, SOCKET_PATH};
use peercred_ipc::Client;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::os::fd::AsFd;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::{Notify, OwnedMutexGuard};
use tracing::{error, info};
use zbus::fdo::DBusProxy;
use zbus::message::Header;
use zbus::names::BusName;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{OwnedValue, Value};
use zbus::{Connection, DBusError, interface};

pub const NAME: &str = "org.freedesktop.PolicyKit1";
pub const PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
const FEATURE_TEMPORARY_AUTHORIZATION: u32 = 1;

type RawSubject = (String, HashMap<String, OwnedValue>);
/// Authorized, challenge, details.
type Reply = (bool, bool, Details);

#[derive(Debug, DBusError)]
#[zbus(prefix = "org.freedesktop.PolicyKit1.Error")]
pub enum Error {
    #[zbus(error)]
    ZBus(zbus::Error),
    Failed(String),
    NotAuthorized(String),
    CancellationIdNotUnique(String),
}

impl From<Refusal> for Error {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::NotTrusted(reason) => Self::NotAuthorized(reason.into()),
            Refusal::UnknownAction(id) => Self::Failed(format!("Action {id} is not registered")),
        }
    }
}

/// The argument of `Changed`, with the numbers that stock uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Actions = 0,
    Sessions = 1,
}

struct Request {
    /// Unique bus name.
    caller: String,
    action_id: String,
    flags: u32,
}

pub struct Service {
    connection: Connection,
    bus: DBusProxy<'static>,
    authority: Arc<Authority>,
    checks: RunningChecks,
    /// One question at a time is open in authd. The others wait here, so that they cannot put
    /// more than one dialog before the dialog of authsudo.
    dialog_turn: Arc<tokio::sync::Mutex<()>>,
}

impl Service {
    pub async fn new(connection: Connection, authority: Arc<Authority>) -> zbus::Result<Self> {
        Ok(Self {
            bus: DBusProxy::new(&connection).await?,
            connection,
            authority,
            checks: RunningChecks::default(),
            dialog_turn: Arc::default(),
        })
    }

    async fn answer(
        &self,
        request: Request,
        subject: RawSubject,
        mut details: Details,
        cancelled: &Notify,
    ) -> Result<Reply, Error> {
        let caller_uid = self.identify(&request.caller).await?.uid;
        let subject = self.resolve(subject).await?;
        let actions = self.authority.actions();
        let question = Question {
            action_id: &request.action_id,
            session: self.authority.session_of(&subject),
            subject: &subject,
            flags: request.flags,
        };
        require_trusted_caller(&actions, caller_uid, &question, &details)?;

        let verdict = self.authority.decide(&actions, &question, &mut details)?;
        let Verdict::Challenge(implicit) = verdict else {
            return Ok((verdict == Verdict::Authorized, false, details));
        };
        let interactive = request.flags & ALLOW_INTERACTION != 0;
        let Some(operator) = dialog_operator(implicit, &question).filter(|_| interactive) else {
            return Ok((false, true, details));
        };
        let dialog = PolkitQuestion {
            uid: operator.uid,
            session_id: operator.id.clone(),
            action_id: request.action_id.clone(),
            message: dialog_message(&actions[&request.action_id], &details),
        };
        if implicit.keeps() {
            let key = "polkit.retains_authorization_after_challenge";
            details.insert(key.into(), "true".into());
        }
        let answer = tokio::select! {
            answer = self.ask(dialog, &request.caller, &question) => answer,
            () = cancelled.notified() => PolkitAnswer::Unavailable,
        };
        info!("answer for {}: {answer:?}", request.action_id);
        if answer == PolkitAnswer::Declined {
            details.insert("polkit.dismissed".into(), "true".into());
        }
        let authorized =
            answer == PolkitAnswer::Confirmed && self.is_current(&request.caller, &question).await;
        if authorized && implicit.keeps() {
            let id = self.store_grant(grant_for(&question, implicit)?).await;
            details.insert("polkit.temporary_authorization_id".into(), id);
        }
        Ok((authorized, false, details))
    }

    /// Asks when no other question is open, if somebody still waits for the answer.
    async fn ask(
        &self,
        dialog: PolkitQuestion,
        caller: &str,
        question: &Question<'_>,
    ) -> PolkitAnswer {
        let turn = Arc::clone(&self.dialog_turn).lock_owned().await;
        if !self.is_current(caller, question).await {
            return PolkitAnswer::Unavailable;
        }
        info!("asking uid {} about {}", dialog.uid, dialog.action_id);
        ask_authd(dialog, turn).await
    }

    /// Whether the caller, the subject and its session still exist.
    async fn is_current(&self, caller: &str, question: &Question<'_>) -> bool {
        let subject = question.subject;
        let session_id = |session: &Session| session.id.clone();
        let same_session = self.authority.session_of(subject).as_ref().map(session_id)
            == question.session.as_ref().map(session_id);
        let subject_name_lives = match &subject.bus_name {
            Some(name) => self.is_connected(name).await,
            None => true,
        };
        let process_lives = subject
            .process
            .as_ref()
            .is_some_and(|process| process.live_pid().is_some());
        same_session && process_lives && subject_name_lives && self.is_connected(caller).await
    }

    async fn is_connected(&self, name: &str) -> bool {
        let Ok(name) = BusName::try_from(name) else {
            return false;
        };
        self.bus.name_has_owner(name).await.unwrap_or(false)
    }

    /// The owner of a bus name, as the bus recorded it at connection time.
    async fn identify(&self, name: &str) -> Result<Subject, Error> {
        let bus_name = BusName::try_from(name).map_err(|error| failed(&error))?;
        let credentials = self
            .bus
            .get_connection_credentials(bus_name)
            .await
            .map_err(|error| failed(&error))?;
        let uid = credentials
            .unix_user_id()
            .ok_or_else(|| Error::Failed(format!("no uid for {name}")))?;
        let process = credentials
            .process_fd()
            .and_then(|fd| fd.as_fd().try_clone_to_owned().ok())
            .and_then(|fd| Process::from_pidfd(fd, uid).ok());
        let in_admin_group = match credentials.unix_group_ids() {
            Some(gids) => has_admin_group(gids),
            None => is_admin(uid),
        };
        Ok(Subject {
            uid,
            uid_verified: true,
            in_admin_group,
            process: process.map(Arc::new),
            bus_name: Some(name.to_string()),
        })
    }

    async fn resolve(&self, (kind, fields): RawSubject) -> Result<Subject, Error> {
        match kind.as_str() {
            "system-bus-name" => {
                let name: String = field(&fields, "name")?;
                if !name.starts_with(':') {
                    let reason = format!("`{name}' is not a valid unique name");
                    return Err(Error::Failed(reason));
                }
                self.identify(&name).await
            }
            "unix-process" => resolve_process(&fields),
            _ => Err(Error::Failed(format!("Unknown subject of kind `{kind}'"))),
        }
    }

    /// Stores the authorization and removes it after its lifetime.
    async fn store_grant(&self, grant: Grant) -> String {
        let id = self.authority.add_grant(grant);
        announce_change(&self.connection, Change::Actions).await;
        let (connection, authority) = (self.connection.clone(), Arc::clone(&self.authority));
        let expired = id.clone();
        tokio::spawn(async move {
            tokio::time::sleep(LIFETIME).await;
            authority.remove_grant(&expired);
            announce_change(&connection, Change::Actions).await;
        });
        id
    }
}

#[interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl Service {
    #[zbus(property(emits_changed_signal = "const"))]
    fn backend_name(&self) -> &str {
        "authd"
    }

    #[zbus(property(emits_changed_signal = "const"))]
    fn backend_version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    #[zbus(property(emits_changed_signal = "const"))]
    fn backend_features(&self) -> u32 {
        FEATURE_TEMPORARY_AUTHORIZATION
    }

    #[zbus(signal)]
    async fn changed(emitter: &SignalEmitter<'_>, change: u16) -> zbus::Result<()>;

    async fn check_authorization(
        &self,
        #[zbus(header)] header: Header<'_>,
        subject: RawSubject,
        action_id: String,
        details: Details,
        flags: u32,
        cancellation_id: String,
    ) -> Result<(Reply,), Error> {
        let caller = sender(&header)?;
        let check = self.checks.start(&caller, &cancellation_id)?;
        let request = Request {
            caller,
            action_id,
            flags,
        };
        let reply = self.answer(request, subject, details, &check.cancelled);
        Ok((reply.await?,))
    }

    fn cancel_check_authorization(
        &self,
        #[zbus(header)] header: Header<'_>,
        cancellation_id: String,
    ) -> Result<(), Error> {
        let caller = sender(&header)?;
        self.checks.cancel(&caller, &cancellation_id)
    }

    /// `systemctl` starts `pkttyagent`, which prints an error if it cannot register. The agent
    /// is never asked, because authd shows the dialog.
    fn register_authentication_agent_with_options(
        &self,
        _subject: RawSubject,
        _locale: String,
        _object_path: String,
        _options: HashMap<String, OwnedValue>,
    ) {
    }

    fn unregister_authentication_agent(&self, _subject: RawSubject, _object_path: String) {}
}

fn sender(header: &Header<'_>) -> Result<String, Error> {
    let sender = header.sender().map(ToString::to_string);
    sender.ok_or_else(|| Error::Failed("message without sender".into()))
}

fn failed(error: &impl ToString) -> Error {
    Error::Failed(error.to_string())
}

fn field<T>(fields: &HashMap<String, OwnedValue>, name: &str) -> Result<T, Error>
where
    T: for<'a> TryFrom<&'a Value<'a>>,
{
    fields
        .get(name)
        .and_then(|value| T::try_from(value).ok())
        .ok_or_else(|| Error::Failed(format!("Error parsing subject: no valid `{name}'")))
}

/// A process named by descriptor and uid, or by pid and start time with an optional uid.
fn resolve_process(fields: &HashMap<String, OwnedValue>) -> Result<Subject, Error> {
    let claimed_uid = field::<i32>(fields, "uid")
        .ok()
        .and_then(|uid| u32::try_from(uid).ok());
    let process = match fields.get("pidfd").map(|value| &**value) {
        Some(Value::Fd(fd)) => {
            let uid = claimed_uid.ok_or_else(|| Error::Failed("'pidfd' without 'uid'".into()))?;
            let fd = fd.as_fd().try_clone_to_owned().map_err(|e| failed(&e))?;
            Process::from_pidfd(fd, uid)
        }
        _ => {
            let pid = field(fields, "pid")?;
            let uid = claimed_uid
                .or_else(|| real_uid(pid))
                .ok_or_else(|| Error::Failed("no uid for the process subject".into()))?;
            Process::from_pid(pid, field(fields, "start-time")?, uid)
        }
    }
    .map_err(Error::Failed)?;
    let current_uid = process
        .current_uid()
        .ok_or_else(|| Error::Failed("the process subject has exited".into()))?;
    Ok(Subject {
        uid: process.uid(),
        uid_verified: process.uid() == current_uid,
        in_admin_group: is_admin(process.uid()),
        process: Some(Arc::new(process)),
        bus_name: None,
    })
}

fn grant_for(question: &Question, implicit: Implicit) -> Result<Grant, Error> {
    let gone = || Error::Failed("the subject has exited".into());
    let session = question.session.as_ref().ok_or_else(gone)?;
    let process = question.subject.process.as_ref().ok_or_else(gone)?;
    Ok(Grant {
        action_id: question.action_id.to_string(),
        process: Arc::clone(process),
        session_id: session.id.clone(),
        admin: matches!(implicit, Implicit::AuthAdmin { .. }).then_some(session.uid),
    })
}

/// One connection for each question, so authd's reply cannot belong to another one. The turn
/// ends when authd has answered, also if the question was cancelled before.
async fn ask_authd(question: PolkitQuestion, turn: OwnedMutexGuard<()>) -> PolkitAnswer {
    let request = DaemonRequest::PolkitConfirm(question);
    let call = tokio::task::spawn_blocking(move || {
        let _turn = turn;
        Client::call(SOCKET_PATH, &request)
    });
    match call.await {
        Ok(Ok(answer)) => answer,
        Ok(Err(error)) => {
            error!("authd did not answer: {error}");
            PolkitAnswer::Unavailable
        }
        Err(error) => {
            error!("authd call failed: {error}");
            PolkitAnswer::Unavailable
        }
    }
}

pub async fn announce_change(connection: &Connection, change: Change) {
    let sent = match SignalEmitter::new(connection, PATH) {
        Ok(emitter) => Service::changed(&emitter, change as u16).await,
        Err(error) => Err(error),
    };
    if let Err(error) = sent {
        error!("cannot send Changed: {error}");
    }
}

type CheckKey = (String, String);
type CheckTable = Arc<Mutex<HashMap<CheckKey, Arc<Notify>>>>;

/// Checks that their caller can cancel.
#[derive(Default)]
struct RunningChecks(CheckTable);

/// Stays in the table until it is dropped.
struct RunningCheck {
    key: CheckKey,
    cancelled: Arc<Notify>,
    table: CheckTable,
}

impl RunningChecks {
    fn start(&self, caller: &str, id: &str) -> Result<RunningCheck, Error> {
        let key = (caller.to_string(), id.to_string());
        let cancelled = Arc::new(Notify::new());
        if !id.is_empty() {
            match lock(&self.0).entry(key.clone()) {
                Entry::Occupied(_) => {
                    let reason =
                        format!("Given cancellation_id {id} is already in use for name {caller}");
                    return Err(Error::CancellationIdNotUnique(reason));
                }
                Entry::Vacant(entry) => entry.insert(Arc::clone(&cancelled)),
            };
        }
        Ok(RunningCheck {
            key,
            cancelled,
            table: Arc::clone(&self.0),
        })
    }

    fn cancel(&self, caller: &str, id: &str) -> Result<(), Error> {
        let table = lock(&self.0);
        let check = table
            .get(&(caller.to_string(), id.to_string()))
            .ok_or_else(|| {
                Error::Failed(format!("No such cancellation_id `{id}' for name {caller}"))
            })?;
        check.notify_one();
        Ok(())
    }
}

impl Drop for RunningCheck {
    fn drop(&mut self) {
        lock(&self.table).remove(&self.key);
    }
}

fn lock(table: &CheckTable) -> std::sync::MutexGuard<'_, HashMap<CheckKey, Arc<Notify>>> {
    table.lock().unwrap_or_else(PoisonError::into_inner)
}
