mod archive;

use super::*;
use std::io::{BufRead, BufReader, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

static NEXT: AtomicUsize = AtomicUsize::new(0);

/// A fake pi server: the requester belongs to `root` (`None`: unknown, `Some((root, state))`),
/// every question is answered with `reply`, and every root query answers `root_state`.
struct FakePi {
    attest: String,
    approve: String,
    asked: Arc<AtomicUsize>,
}

fn listen(prefix: &str) -> (String, UnixListener) {
    let name = format!(
        "authd-pi-test-{prefix}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    (
        format!("@{name}"),
        UnixListener::bind_addr(&address).unwrap(),
    )
}

fn serve(listener: UnixListener, answer: impl Fn(&serde_json::Value) -> String + Send + 'static) {
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            let reply = answer(&serde_json::from_str(&line).unwrap());
            let _ = stream.write_all(format!("{reply}\n").as_bytes());
        }
    });
}

impl FakePi {
    fn start(root: Option<(&'static str, &'static str)>, reply: &'static str) -> Self {
        let (attest, attest_listener) = listen("attest");
        let (approve, approve_listener) = listen("approve");
        serve(attest_listener, move |request| {
            if request.get("rootRef").is_some() {
                return r#"{"state":"active","authsudoGeneration":0}"#.into();
            }
            match root {
                Some((root, state)) => serde_json::json!({"status": "known", "sessionId": "s",
                    "rootRef": root, "label": "probe", "state": state, "authsudoGeneration":0})
                .to_string(),
                None => r#"{"status":"unknown"}"#.into(),
            }
        });
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        serve(approve_listener, move |_| {
            count.fetch_add(1, Ordering::Relaxed);
            reply.into()
        });
        Self {
            attest,
            approve,
            asked,
        }
    }

    fn sessions(&self, state: &Path) -> PiSessions {
        let (attest, approve) = (self.attest.clone(), self.approve.clone());
        PiSessions {
            local_host: None,
            grants: Grants::new(state.to_path_buf()),
            config_grants: Grants::new(state.with_file_name(CONFIG_ACCESS_STATE)),
            server: Box::new(move |_| {
                PiServer::unverified(&attest, &approve, Duration::from_secs(5))
            }),
        }
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::Relaxed)
    }
}

/// A live requester process, ended when dropped.
struct Requester(Child);

impl Requester {
    fn id(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for Requester {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn requester() -> Requester {
    Requester(Command::new("sleep").arg("30").spawn().unwrap())
}

fn answered(choice: &str) -> &'static str {
    Box::leak(format!(r#"{{"status":"answered","choice":"{choice}"}}"#).into_boxed_str())
}

fn is_success(response: Option<AuthResponse>) -> bool {
    matches!(response, Some(AuthResponse::Success { pid: 0 }))
}

#[test]
fn headless_immediate_policy_requires_verified_classification() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let child = requester();
    let check = |pi: &FakePi| {
        let mut sessions = pi.sessions(&state);
        sessions.local_host = Some("agent-server".into());
        sessions.confirm_headless(child.id(), "authsudo id")
    };
    let mut outside = FakePi::start(None, answered(pi_session::DENY));
    assert!(matches!(
        check(&outside),
        AuthResponse::ConfirmationDeclined
    ));
    outside.attest.push_str("-offline");
    assert!(matches!(
        check(&outside),
        AuthResponse::ConfirmationUnavailable
    ));
    for (root, status, questions) in [
        ("agent-server/r", "active", 1),
        ("aso/r", "active", 0),
        ("agent-server/r", "archived", 0),
    ] {
        let pi = FakePi::start(Some((root, status)), answered(pi_session::DENY));
        assert!(matches!(
            check(&pi),
            AuthResponse::ConfirmationDeclined | AuthResponse::ConfirmationUnavailable
        ));
        assert_eq!(pi.asked(), questions);
    }
    assert!(!state.exists());
    let local = FakePi::start(
        Some(("agent-server/r", "active")),
        answered(pi_session::ALLOW_SESSION),
    );
    for _ in 0..2 {
        assert!(matches!(check(&local), AuthResponse::Success { .. }));
    }
    assert_eq!(local.asked(), 1);
}

#[test]
fn remote_root_cannot_use_a_saved_grant_or_receive_one() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let pi = FakePi::start(
        Some(("aso/r1", "active")),
        answered(pi_session::ALLOW_SESSION),
    );
    let child = requester();
    let mut sessions = pi.sessions(&state);
    assert!(is_success(sessions.confirm(child.id(), "authsudo id")));
    sessions.local_host = Some("agent-server".into());
    assert!(matches!(
        sessions.confirm(child.id(), "authsudo id"),
        Some(AuthResponse::ConfirmationDeclined)
    ));
    let server = (sessions.server)(1000);
    assert!(
        sessions
            .manage_for_server(&server, 1000, "aso/r1", PiGrantAction::Grant(child.id(), 1))
            .is_err()
    );
    assert_eq!(pi.asked(), 1);
}

#[test]
fn allow_once_runs_one_call_and_asks_again() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let pi = FakePi::start(Some(("aso/r1", "active")), answered(pi_session::ALLOW_ONCE));
    let sessions = pi.sessions(&state);
    let child = requester();
    for _ in 0..2 {
        assert!(is_success(sessions.confirm(child.id(), "authsudo id")));
    }
    assert_eq!(pi.asked(), 2);
    assert!(!state.exists());
}

#[test]
fn allow_for_this_session_covers_later_calls_of_that_tree_only() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("authd/grants.json");
    let pi = FakePi::start(
        Some(("aso/r1", "active")),
        answered(pi_session::ALLOW_SESSION),
    );
    let child = requester();
    assert!(is_success(
        pi.sessions(&state).confirm(child.id(), "authsudo id")
    ));
    // A new authd instance reads the saved grant: no second question.
    assert!(is_success(
        pi.sessions(&state)
            .confirm(child.id(), "authsudo -u allison id")
    ));
    assert_eq!(pi.asked(), 1);
    let uid = pi_session::requester(child.id()).unwrap().0;
    assert_eq!(
        Grants::new(state.clone()).read().unwrap(),
        BTreeMap::from([(format!("{uid} aso/r1"), 0)])
    );
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let other = FakePi::start(Some(("aso/r2", "active")), answered(pi_session::DENY));
    let response = other.sessions(&state).confirm(child.id(), "authsudo id");
    assert!(matches!(response, Some(AuthResponse::ConfirmationDeclined)));
    assert_eq!(other.asked(), 1);
}

fn confirm_access(sessions: &PiSessions, child: &Requester) -> Option<AuthResponse> {
    let start_time = pi_session::requester(child.id()).unwrap().1;
    let request = ["requests config access".to_string(), "/etc/x".to_string()];
    sessions.confirm_access((child.id(), start_time), Path::new("/usr/bin/x"), &request)
}

#[test]
fn config_access_allowed_once_or_denied_is_asked_again_even_with_an_authsudo_grant() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let child = requester();
    let root = Some(("aso/r1", "active"));
    let granting = FakePi::start(root, answered(pi_session::ALLOW_SESSION));
    assert!(is_success(
        granting.sessions(&state).confirm(child.id(), "authsudo id")
    ));

    let deny = FakePi::start(root, answered(pi_session::DENY));
    let once = FakePi::start(root, answered(pi_session::ALLOW_ONCE));
    for _ in 0..2 {
        let denied = confirm_access(&deny.sessions(&state), &child);
        assert!(matches!(denied, Some(AuthResponse::ProcessDenied)));
        let allowed = confirm_access(&once.sessions(&state), &child);
        assert!(matches!(allowed, Some(AuthResponse::ProcessAllowed)));
    }
    assert_eq!((deny.asked(), once.asked()), (2, 2));
}

#[test]
fn config_access_for_the_asking_session_covers_no_other_session_and_no_authsudo() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let (child, later) = (requester(), requester());
    let pi = FakePi::start(
        Some(("aso/r1", "active")),
        answered(pi_session::ALLOW_SESSION),
    );
    // A new authd instance and another process of the session need no second question.
    for process in [&child, &later] {
        let response = confirm_access(&pi.sessions(&state), process);
        assert!(matches!(response, Some(AuthResponse::ProcessAllowed)));
    }
    assert_eq!(pi.asked(), 1);

    let other = FakePi::start(Some(("aso/r2", "active")), answered(pi_session::DENY));
    let response = confirm_access(&other.sessions(&state), &child);
    assert!(matches!(response, Some(AuthResponse::ProcessDenied)));
    assert_eq!(other.asked(), 1);

    let authsudo = FakePi::start(Some(("aso/r1", "active")), answered(pi_session::DENY));
    let response = authsudo.sessions(&state).confirm(child.id(), "authsudo id");
    assert!(matches!(response, Some(AuthResponse::ConfirmationDeclined)));
}

#[test]
fn config_access_without_an_answer_is_unavailable_and_unattested_gets_the_lock_dialog() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let child = requester();
    let silent = FakePi::start(Some(("aso/r1", "active")), r#"{"status":"timeout"}"#);
    let response = confirm_access(&silent.sessions(&state), &child);
    assert!(matches!(
        response,
        Some(AuthResponse::ConfirmationUnavailable)
    ));
    for root in [None, Some(("aso/r1", "archived"))] {
        let pi = FakePi::start(root, answered(pi_session::ALLOW_ONCE));
        assert!(confirm_access(&pi.sessions(&state), &child).is_none());
        assert_eq!(pi.asked(), 0);
    }
}

#[test]
fn failures_deny_and_unknown_processes_get_the_lock_dialog() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let child = requester();
    for reply in [
        r#"{"status":"timeout"}"#,
        r#"{"status":"cancelled"}"#,
        "garbage",
    ] {
        let pi = FakePi::start(Some(("aso/r1", "active")), reply);
        let response = pi.sessions(&state).confirm(child.id(), "authsudo id");
        assert!(
            matches!(response, Some(AuthResponse::ConfirmationUnavailable)),
            "{reply}"
        );
    }
    for root in [None, Some(("aso/r1", "archived"))] {
        let pi = FakePi::start(root, answered(pi_session::ALLOW_ONCE));
        assert!(
            pi.sessions(&state)
                .confirm(child.id(), "authsudo id")
                .is_none()
        );
        assert_eq!(pi.asked(), 0);
    }
}

#[test]
fn a_grant_of_an_archived_tree_is_not_used_and_is_dropped_on_the_next_save() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let grants = Grants::new(state.clone());
    fs::write(&state, r#"["1000 aso/old", "1001 aso/other-user"]"#).unwrap();
    assert!(grants.contains(1000, "aso/old", 0).unwrap());
    assert!(!grants.contains(1000, "aso/old", 1).unwrap());
    let pi = FakePi::start(
        Some(("aso/old", "archived")),
        answered(pi_session::ALLOW_ONCE),
    );
    let child = requester();
    assert!(
        pi.sessions(&state)
            .confirm(child.id(), "authsudo id")
            .is_none()
    );
    grants
        .insert(1000, "aso/new", 1, |root| (root != "aso/old").then_some(0))
        .unwrap();
    assert_eq!(
        grants.read().unwrap(),
        BTreeMap::from([
            ("1000 aso/new".to_string(), 1),
            ("1001 aso/other-user".to_string(), 0)
        ])
    );
}

#[test]
fn the_menu_reads_and_revokes_only_the_selected_users_tree() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let pi = FakePi::start(
        Some(("aso/r1", "active")),
        answered(pi_session::ALLOW_SESSION),
    );
    let child = requester();
    let uid = pi_session::requester(child.id()).unwrap().0;
    assert!(is_success(
        pi.sessions(&state).confirm(child.id(), "authsudo id")
    ));
    let grants = Grants::new(state.clone());
    grants.insert(uid, "aso/r2", 0, |_| Some(0)).unwrap();
    grants.insert(uid + 1, "aso/r1", 0, |_| Some(0)).unwrap();
    let sessions = pi.sessions(&state);
    let server = (sessions.server)(uid);
    assert!(
        sessions
            .manage_for_server(&server, uid, "aso/r1", PiGrantAction::List)
            .unwrap()
    );
    assert!(
        !sessions
            .manage_for_server(&server, uid, "aso/r1", PiGrantAction::Revoke)
            .unwrap()
    );
    let saved = Grants::new(state.clone());
    assert!(!saved.contains(uid, "aso/r1", 0).unwrap());
    assert!(saved.contains(uid, "aso/r2", 0).unwrap());
    assert!(saved.contains(uid + 1, "aso/r1", 0).unwrap());
    let deny = FakePi::start(Some(("aso/r1", "active")), answered(pi_session::DENY));
    assert!(matches!(
        deny.sessions(&state).confirm(child.id(), "authsudo id"),
        Some(AuthResponse::ConfirmationDeclined)
    ));
    assert_eq!(deny.asked(), 1);
}

#[test]
fn the_menu_reads_and_revokes_config_access_apart_from_authsudo() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let pi = FakePi::start(
        Some(("aso/r1", "active")),
        answered(pi_session::ALLOW_SESSION),
    );
    let child = requester();
    let uid = pi_session::requester(child.id()).unwrap().0;
    let sessions = pi.sessions(&state);
    let server = (sessions.server)(uid);
    let manage = |action| {
        sessions
            .manage_for_server(&server, uid, "aso/r1", action)
            .unwrap()
    };
    assert!(is_success(sessions.confirm(child.id(), "authsudo id")));
    assert!(!manage(PiGrantAction::ListConfigAccess));
    confirm_access(&sessions, &child);
    assert!(manage(PiGrantAction::ListConfigAccess));

    assert!(!manage(PiGrantAction::RevokeConfigAccess));
    assert!(!manage(PiGrantAction::ListConfigAccess));
    assert!(manage(PiGrantAction::List));
    // The next protected access asks again.
    let asked = pi.asked();
    confirm_access(&sessions, &child);
    assert_eq!(pi.asked(), asked + 1);

    manage(PiGrantAction::Revoke);
    assert!(manage(PiGrantAction::ListConfigAccess));
}

#[test]
fn the_menu_only_saves_an_explicitly_approved_grant() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let child = requester();
    let (uid, start) = pi_session::requester(child.id()).unwrap();
    for reply in [
        answered(pi_session::DENY),
        answered(pi_session::ALLOW_ONCE),
        r#"{"status":"cancelled"}"#,
        r#"{"status":"timeout"}"#,
        answered(pi_session::ALLOW_SESSION),
    ] {
        let pi = FakePi::start(Some(("aso/r1", "active")), reply);
        let sessions = pi.sessions(&state);
        let server = (sessions.server)(uid);
        let granted = sessions.manage_for_server(
            &server,
            uid,
            "aso/r1",
            PiGrantAction::Grant(child.id(), start),
        );
        let approved = reply == answered(pi_session::ALLOW_SESSION);
        assert_eq!(granted.ok(), approved.then_some(true));
        assert_eq!(state.exists(), approved);
        assert_eq!(pi.asked(), 1);
    }
    let pi = FakePi::start(Some(("aso/r1", "active")), answered(pi_session::DENY));
    assert!(is_success(
        pi.sessions(&state)
            .confirm(child.id(), "authsudo -u allison id")
    ));
    assert_eq!(pi.asked(), 0);
}

#[test]
fn an_archived_worker_cannot_receive_a_grant_after_approval() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let mut pi = FakePi::start(None, answered(pi_session::ALLOW_SESSION));
    let (address, listener) = listen("archive");
    pi.attest = address;
    let calls = AtomicUsize::new(0);
    serve(listener, move |_| {
        let state = if calls.fetch_add(1, Ordering::Relaxed) == 0 {
            "active"
        } else {
            "archived"
        };
        serde_json::json!({"status":"known", "rootRef":"aso/r1", "sessionId":"r1", "label":"probe", "state":state,"authsudoGeneration":0}).to_string()
    });
    let child = requester();
    let (uid, start) = pi_session::requester(child.id()).unwrap();
    let sessions = pi.sessions(&state);
    let action = PiGrantAction::Grant(child.id(), start);
    assert!(
        sessions
            .manage_for_server(&(sessions.server)(uid), uid, "aso/r1", action)
            .is_err()
    );
    assert_eq!(pi.asked(), 1);
    assert!(!state.exists());
}

#[test]
fn an_attested_worker_without_a_generation_cannot_reuse_a_saved_grant() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let child = requester();
    let (uid, start) = pi_session::requester(child.id()).unwrap();
    fs::write(&state, format!(r#"["{uid} aso/r1"]"#)).unwrap();
    let mut pi = FakePi::start(None, answered(pi_session::ALLOW_SESSION));
    let (address, listener) = listen("missing-generation");
    pi.attest = address;
    serve(listener, |_| {
        r#"{"status":"known","rootRef":"aso/r1","sessionId":"r1","label":"probe","state":"active"}"#
            .into()
    });
    let sessions = pi.sessions(&state);
    assert!(matches!(
        sessions.confirm(child.id(), "authsudo id"),
        Some(AuthResponse::ConfirmationUnavailable)
    ));
    let server = (sessions.server)(uid);
    for action in [PiGrantAction::List, PiGrantAction::Grant(child.id(), start)] {
        assert!(
            sessions
                .manage_for_server(&server, uid, "aso/r1", action)
                .is_err()
        );
    }
    assert_eq!(pi.asked(), 0);
}

#[test]
fn a_menu_grant_requires_the_selected_active_worker() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let child = requester();
    let (uid, start) = pi_session::requester(child.id()).unwrap();
    for root in [
        None,
        Some(("aso/other", "active")),
        Some(("aso/r1", "archived")),
    ] {
        let pi = FakePi::start(root, answered(pi_session::ALLOW_SESSION));
        let sessions = pi.sessions(&state);
        let server = (sessions.server)(uid);
        let action = PiGrantAction::Grant(child.id(), start);
        assert!(
            sessions
                .manage_for_server(&server, uid, "aso/r1", action)
                .is_err()
        );
        assert!(!state.exists());
        assert_eq!(pi.asked(), 0);
    }
}

#[test]
fn a_peer_other_than_the_pi_server_cannot_manage_access() {
    let dir = tempfile::tempdir().unwrap();
    let pi = FakePi::start(
        Some(("aso/r1", "active")),
        answered(pi_session::ALLOW_SESSION),
    );
    let sessions = pi.sessions(&dir.path().join("grants.json"));
    let pid = std::process::id();
    let (uid, start) = pi_session::requester(pid).unwrap();
    for action in [
        PiGrantAction::List,
        PiGrantAction::Grant(pid, start),
        PiGrantAction::Revoke,
        PiGrantAction::ListConfigAccess,
        PiGrantAction::RevokeConfigAccess,
    ] {
        let error = sessions.manage(uid, pid, "aso/r1", action).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Only the local Pi server can manage session grants"
        );
    }
    assert_eq!(pi.asked(), 0);
}

#[test]
fn a_missing_configuration_disables_pi_session_approval() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("pi-sessions.toml");
    let state = dir.path().join("grants.json");
    assert!(PiSessions::load(&config, state.clone()).unwrap().is_none());
    fs::write(&config, "pi_binary = \"/usr/bin/pi\"\n").unwrap();
    assert!(PiSessions::load(&config, state.clone()).unwrap().is_some());
    fs::write(
        &config,
        "pi_binary = \"/usr/bin/pi\"\napproval_timeout_secs = 0\n",
    )
    .unwrap();
    assert!(PiSessions::load(&config, state).is_err());
}
