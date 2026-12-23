//! logind sessions, read from the state files that `sd-login` uses.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const LOGIND_STATE: &str = "/run/systemd";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub uid: u32,
    /// The session has a seat.
    pub local: bool,
    /// One of the user's sessions is in the foreground.
    pub active: bool,
    pub wayland: bool,
}

/// The session that contains `cgroup`, else the graphical session of the user that owns it.
pub fn session_of_cgroup(state: &Path, cgroup: &str) -> Option<Session> {
    let (slices, unit) = split_slices(cgroup);
    let id = match unit.and_then(session_scope_id) {
        Some(id) => id.to_string(),
        None => display_session(state, owner_uid(slices.last()?)?)?,
    };
    read_session(state, id)
}

/// Splits a cgroup path into its leading slices and the unit below them.
fn split_slices(cgroup: &str) -> (Vec<&str>, Option<&str>) {
    let mut names = cgroup.split('/').filter(|name| !name.is_empty()).peekable();
    let mut slices = Vec::new();
    while let Some(slice) = names.next_if(|name| name.ends_with(".slice")) {
        slices.push(slice);
    }
    (slices, names.next())
}

fn session_scope_id(unit: &str) -> Option<&str> {
    let id = unit.strip_prefix("session-")?.strip_suffix(".scope")?;
    let valid = !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_alphanumeric());
    valid.then_some(id)
}

fn owner_uid(slice: &str) -> Option<u32> {
    slice
        .strip_prefix("user-")?
        .strip_suffix(".slice")?
        .parse()
        .ok()
}

fn display_session(state: &Path, uid: u32) -> Option<String> {
    read_state(&state.join("users").join(uid.to_string()))?.remove("DISPLAY")
}

fn read_session(state: &Path, id: String) -> Option<Session> {
    let session = read_state(&state.join("sessions").join(&id))?;
    let uid = session.get("UID")?.parse().ok()?;
    let user = read_state(&state.join("users").join(session.get("UID")?));
    Some(Session {
        id,
        uid,
        local: session.contains_key("SEAT"),
        active: user.is_some_and(|user| user.get("STATE").is_some_and(|s| s == "active")),
        wayland: session.get("TYPE").is_some_and(|kind| kind == "wayland"),
    })
}

fn read_state(path: &Path) -> Option<HashMap<String, String>> {
    let text = fs::read_to_string(path).ok()?;
    let pairs = text.lines().filter_map(|line| line.split_once('='));
    Some(
        pairs
            .filter(|(_, value)| !value.is_empty())
            .map(|(key, value)| (key.to_string(), value.trim_matches('"').to_string()))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let write = |path: &str, text: &str| {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        write("users/1000", "NAME=osso\nSTATE=active\nDISPLAY=4\n");
        write("users/900", "NAME=agent\nSTATE=online\n");
        write("sessions/4", "UID=1000\nSEAT=seat0\nTYPE=wayland\n");
        write("sessions/86", "UID=900\nTYPE=tty\nREMOTE=1\n");
        dir
    }

    #[test]
    fn a_user_service_belongs_to_the_graphical_session() {
        let state = state();
        let cgroup = "/user.slice/user-1000.slice/user@1000.service/session.slice/niri.service";
        let session = session_of_cgroup(state.path(), cgroup).unwrap();
        assert_eq!(
            session,
            Session {
                id: "4".into(),
                uid: 1000,
                local: true,
                active: true,
                wayland: true,
            }
        );
    }

    #[test]
    fn a_remote_login_is_neither_local_nor_active() {
        let state = state();
        let cgroup = "/user.slice/user-900.slice/session-86.scope";
        let session = session_of_cgroup(state.path(), cgroup).unwrap();
        assert!(!session.local && !session.active && !session.wayland);
    }

    #[test]
    fn a_system_service_or_an_ended_session_has_no_session() {
        let state = state();
        for cgroup in [
            "/system.slice/cron.service",
            "/user.slice/user-900.slice/user@900.service/x.service",
            "/user.slice/user-1000.slice/session-9.scope",
            "/",
        ] {
            assert_eq!(session_of_cgroup(state.path(), cgroup), None, "{cgroup}");
        }
    }
}
