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
                return r#"{"state":"active"}"#.into();
            }
            match root {
                Some((root, state)) => serde_json::json!({"status": "known", "sessionId": "s",
                    "rootRef": root, "label": "probe", "state": state})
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
            grants: Grants::new(state.to_path_buf()),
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
    let saved: BTreeSet<String> = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    assert_eq!(saved, BTreeSet::from([format!("{uid} aso/r1")]));
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let other = FakePi::start(Some(("aso/r2", "active")), answered(pi_session::DENY));
    let response = other.sessions(&state).confirm(child.id(), "authsudo id");
    assert!(matches!(response, Some(AuthResponse::ConfirmationDeclined)));
    assert_eq!(other.asked(), 1);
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
    grants.insert(1000, "aso/old", |_| true).unwrap();
    grants.insert(1001, "aso/other-user", |_| false).unwrap();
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
        .insert(1000, "aso/new", |root| root != "aso/old")
        .unwrap();
    let saved: BTreeSet<String> = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    assert_eq!(
        saved,
        BTreeSet::from([
            "1000 aso/new".to_string(),
            "1001 aso/other-user".to_string()
        ])
    );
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
