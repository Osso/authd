//! Questions from `authd-polkitd`, shown in the session of the user who must confirm.

use crate::RequestTrace;
use crate::dialog::{DialogResult, show_polkit_dialog};
use authd_policy::username_from_uid;
use authd_protocol::{PolkitAnswer, PolkitQuestion, wayland_env};
use peercred_ipc::CallerInfo;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;
use tracing::{info, warn};

const AUTHORITY_USER: &str = "polkitd";
const AUTHORITY_BINARY: &str = "/usr/bin/authd-polkitd";
const AUTHORITY_CGROUP: &str = "0::/system.slice/polkit.service";
const ENVIRONMENT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_MESSAGE_CHARS: usize = 500;
const MAX_ID_BYTES: usize = 255;

pub async fn confirm(
    caller: &CallerInfo,
    question: &PolkitQuestion,
    trace: &RequestTrace,
) -> PolkitAnswer {
    let cgroup = fs::read_to_string(format!("/proc/{}/cgroup", caller.pid)).unwrap_or_default();
    if !is_authority(caller, &cgroup) {
        warn!(
            "polkit question refused: uid={} pid={}",
            caller.uid, caller.pid
        );
        return PolkitAnswer::Unavailable;
    }
    if !is_identifier(&question.action_id) || !is_identifier(&question.session_id) {
        warn!("polkit question refused: invalid action or session id");
        return PolkitAnswer::Unavailable;
    }
    let session = match read_session(question).await {
        Ok(session) => session,
        Err(reason) => {
            warn!("no dialog for {}: {reason}", question.action_id);
            return PolkitAnswer::Unavailable;
        }
    };
    let message = clean_message(&question.message);
    let user = (question.uid, session.gid);
    let result = show_polkit_dialog(user, &message, &question.action_id, &session.env, trace).await;
    info!(
        "polkit {} uid={}: {result:?}",
        question.action_id, question.uid
    );
    match result {
        DialogResult::Confirmed => PolkitAnswer::Confirmed,
        DialogResult::Declined => PolkitAnswer::Declined,
        DialogResult::Unavailable | DialogResult::Error | DialogResult::Selected(_) => {
            PolkitAnswer::Unavailable
        }
    }
}

/// The peer is the main binary of `polkit.service`. Only systemd can put a process in that
/// cgroup, so another process with the uid of `polkitd` is refused.
fn is_authority(caller: &CallerInfo, cgroup: &str) -> bool {
    username_from_uid(caller.uid).as_deref() == Some(AUTHORITY_USER)
        && caller.exe == Path::new(AUTHORITY_BINARY)
        && cgroup.trim_end() == AUTHORITY_CGROUP
}

fn is_identifier(text: &str) -> bool {
    let valid = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
    (1..=MAX_ID_BYTES).contains(&text.len()) && text.bytes().all(valid)
}

/// One bounded line without characters that hide or reorder text.
fn clean_message(message: &str) -> String {
    let hides_text = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    message
        .chars()
        .map(|c| if hides_text(c) { ' ' } else { c })
        .take(MAX_MESSAGE_CHARS)
        .collect()
}

struct DialogSession {
    gid: u32,
    env: HashMap<String, String>,
}

/// Reads the display variables from the user's own service manager. The client runs as that
/// user, so root does not parse data from the user's bus.
async fn read_session(question: &PolkitQuestion) -> Result<DialogSession, String> {
    let runtime_dir = format!("/run/user/{}", question.uid);
    let owner = fs::metadata(&runtime_dir).map_err(|e| format!("{runtime_dir}: {e}"))?;
    if owner.uid() != question.uid {
        return Err(format!("{runtime_dir} has another owner"));
    }
    let output = Command::new("/usr/bin/systemctl")
        .args(["--user", "show-environment"])
        .env_clear()
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .uid(question.uid)
        .gid(owner.gid())
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(ENVIRONMENT_TIMEOUT, output)
        .await
        .map_err(|_| "the user manager did not answer".to_string())?
        .map_err(|error| format!("systemctl: {error}"))?;
    let env = parse_environment(&String::from_utf8_lossy(&output.stdout));
    if env.get("XDG_SESSION_ID") != Some(&question.session_id) {
        return Err("the graphical session is not the session of the request".into());
    }
    Ok(DialogSession {
        gid: owner.gid(),
        env,
    })
}

fn parse_environment(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(key, _)| wayland_env().contains(key))
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(uid: u32, exe: &str) -> CallerInfo {
        CallerInfo {
            uid,
            gid: uid,
            pid: 1,
            exe: exe.into(),
        }
    }

    fn uid_of(name: &str) -> u32 {
        (0..1000)
            .find(|uid| username_from_uid(*uid).as_deref() == Some(name))
            .unwrap()
    }

    #[test]
    fn only_the_service_process_may_ask() {
        let polkitd = uid_of(AUTHORITY_USER);
        let service = "0::/system.slice/polkit.service\n";
        let accepted = |uid, exe, cgroup| is_authority(&peer(uid, exe), cgroup);
        assert!(accepted(polkitd, AUTHORITY_BINARY, service));
        assert!(!accepted(0, AUTHORITY_BINARY, service));
        assert!(!accepted(polkitd, "/usr/bin/bash", service));
        for cgroup in [
            "",
            "0::/system.slice/other.service\n",
            "0::/system.slice/polkit.service/child\n",
            "0::/user.slice/user-1000.slice/polkit.service\n",
        ] {
            assert!(!accepted(polkitd, AUTHORITY_BINARY, cgroup), "{cgroup:?}");
        }
    }

    #[tokio::test]
    async fn a_refused_peer_gets_no_decision() {
        let question = PolkitQuestion {
            uid: 1000,
            session_id: "4".into(),
            action_id: "org.example.edit".into(),
            message: "Edit".into(),
        };
        let caller = peer(1000, "/usr/bin/bash");
        let answer = confirm(&caller, &question, &RequestTrace::new()).await;
        assert_eq!(answer, PolkitAnswer::Unavailable);
    }

    #[test]
    fn dialog_text_is_one_bounded_visible_line() {
        assert_eq!(clean_message("a\nb\u{202e}c\u{1b}[1m"), "a b c [1m");
        assert_eq!(clean_message(&"é".repeat(9999)).chars().count(), 500);
        assert!(is_identifier("org.freedesktop.login1.power-off"));
        for bad in ["", "a b", "a\nb", "../4", &"a".repeat(256)] {
            assert!(!is_identifier(bad), "{bad:?}");
        }
    }

    #[test]
    fn only_display_variables_are_kept() {
        let env = parse_environment("WAYLAND_DISPLAY=wayland-1\nLD_PRELOAD=/x\nXDG_SESSION_ID=4\n");
        assert_eq!(env.len(), 2);
        assert_eq!(env["WAYLAND_DISPLAY"], "wayland-1");
    }
}
