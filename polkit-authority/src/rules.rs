//! The stock JavaScript rules that have an effect on this machine, as code.
//! `tests/parity.py` fails when the installed rule files differ from the ones converted here.

use crate::actions::{Action, Implicit};
use crate::authority::Subject;
use crate::session::Session;
use authd_policy::{has_group, user_in_group, username_from_uid};

const ADMIN_GROUP: &str = "wheel";

pub fn is_admin(uid: u32) -> bool {
    user_in_group(uid, ADMIN_GROUP)
}

/// Whether a process that connected to the bus with `gids` still has the admin group.
pub fn has_admin_group(gids: &[u32]) -> bool {
    has_group(gids, ADMIN_GROUP)
}

/// The default from the policy file for the state of the subject's session.
pub fn session_default(action: &Action, session: Option<&Session>) -> Implicit {
    let local = session.is_some_and(|session| session.local);
    let active = session.is_some_and(|session| session.active);
    match (local, active) {
        (true, true) => action.active,
        (true, false) => action.inactive,
        (false, _) => action.any,
    }
}

/// Whether a rule authorizes the subject without a question.
pub fn rule_allows(action_id: &str, subject: &Subject, session: Option<&Session>) -> bool {
    let uid = subject.uid;
    let local_admin = subject.in_admin_group && session.is_some_and(|session| session.local);
    let active = session.is_some_and(|session| session.active);
    match action_id {
        "org.freedesktop.NetworkManager.settings.modify.system" => local_admin,
        "org.gtk.vfs.file-operations-helper" | "org.freedesktop.fwupd.update-internal" => {
            local_admin && active
        }
        "org.freedesktop.login1.power-off-ignore-inhibit"
        | "org.freedesktop.login1.reboot-ignore-inhibit"
        | "org.freedesktop.login1.halt-ignore-inhibit"
        | "org.freedesktop.login1.suspend-ignore-inhibit"
        | "org.freedesktop.login1.hibernate-ignore-inhibit" => uid == 0,
        "org.freedesktop.fwupd.get-remotes" | "org.freedesktop.fwupd.refresh-remote" => {
            username_from_uid(uid).as_deref() == Some("fwupd")
        }
        _ => false,
    }
}
