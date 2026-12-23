//! The stock JavaScript rules that have an effect on this machine, as code.
//! `tests/parity` fails when the installed rule files differ from the ones converted here.

use crate::actions::{Action, Implicit};
use crate::session::Session;
use authd_policy::{user_in_group, username_from_uid};

const ADMIN_GROUP: &str = "wheel";

pub fn is_admin(uid: u32) -> bool {
    user_in_group(uid, ADMIN_GROUP)
}

/// The authorization of `uid` for `action` before temporary authorizations.
pub fn implicit_authorization(action: &Action, uid: u32, session: Option<&Session>) -> Implicit {
    let local = session.is_some_and(|session| session.local);
    let active = session.is_some_and(|session| session.active);
    if rule_allows(&action.id, uid, local, active) {
        return Implicit::Yes;
    }
    match (local, active) {
        (true, true) => action.active,
        (true, false) => action.inactive,
        (false, _) => action.any,
    }
}

fn rule_allows(action_id: &str, uid: u32, local: bool, active: bool) -> bool {
    match action_id {
        "org.freedesktop.NetworkManager.settings.modify.system" => local && is_admin(uid),
        "org.gtk.vfs.file-operations-helper" | "org.freedesktop.fwupd.update-internal" => {
            local && active && is_admin(uid)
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
