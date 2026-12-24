use super::*;
use std::io::{BufRead, BufReader, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// A one-connection fake pi server: records the request line and sends `reply`.
fn fake_server(reply: &str) -> (String, thread::JoinHandle<serde_json::Value>) {
    let reply = reply.to_owned();
    let name = format!(
        "pi-session-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let listener = UnixListener::bind_addr(&address).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        stream.write_all(reply.as_bytes()).unwrap();
        serde_json::from_str(&line).unwrap()
    });
    (format!("@{name}"), server)
}

fn trusting(socket: &str, timeout_secs: u64) -> PiServer {
    PiServer {
        uid: uid(),
        binary: "/fake/pi".into(),
        attestation_socket: socket.into(),
        approval_socket: socket.into(),
        approval_timeout: Duration::from_secs(timeout_secs),
        verify: |_, _, _| true,
    }
}

fn prompt() -> Prompt<'static> {
    Prompt {
        pid: 42,
        start_time: 7,
        title: "Authorization Required",
        message: "Run as root",
        detail: "systemctl restart foo",
    }
}

fn this_process() -> PidMonitor {
    PidMonitor::open(std::process::id()).unwrap()
}

#[test]
fn attestation_returns_only_active_sessions_with_a_root_ref() {
    let cases = [
        (
            "{\"status\":\"known\",\"sessionId\":\"s\",\"rootRef\":\"aso/r1\",\"label\":\"authd\",\"state\":\"active\"}\n",
            Some(PiSession {
                root_ref: "aso/r1".into(),
                label: "authd".into(),
                authsudo_generation: None,
            }),
        ),
        (
            "{\"status\":\"known\",\"sessionId\":\"s\",\"rootRef\":\"aso/r1\",\"label\":\"x\",\"state\":\"archived\"}\n",
            None,
        ),
        (
            "{\"status\":\"known\",\"sessionId\":\"s\",\"rootRef\":\"r1\",\"label\":\"x\",\"state\":\"active\"}\n",
            None,
        ),
        ("{\"status\":\"unknown\"}\n", None),
    ];
    for (reply, expected) in cases {
        let (socket, server) = fake_server(reply);
        assert_eq!(trusting(&socket, 1).attest(42, 7), expected, "{reply}");
        assert_eq!(
            server.join().unwrap(),
            serde_json::json!({"pid": 42, "startTime": 7})
        );
    }
}

#[test]
fn classify_distinguishes_verified_unknown_active_and_unavailable_outcomes() {
    let active = PiSession {
        root_ref: "aso/r1".into(),
        label: "authd".into(),
        authsudo_generation: Some(7),
    };
    let verified_cases = [
        (
            "{\"status\":\"known\",\"sessionId\":\"s\",\"rootRef\":\"aso/r1\",\"label\":\"authd\",\"state\":\"active\",\"authsudoGeneration\":7}\n",
            Ok(Some(active)),
        ),
        ("{\"status\":\"unknown\"}\n", Ok(None)),
        (
            "{\"status\":\"known\",\"sessionId\":\"s\",\"rootRef\":\"aso/r1\",\"label\":\"x\",\"state\":\"archived\"}\n",
            Err("pi server attests the session as \"archived\", not active".into()),
        ),
        (
            "{\"status\":\"known\",\"sessionId\":\"s\",\"rootRef\":\"aso/r1\",\"label\":\"x\",\"state\":\"deleted\"}\n",
            Err("pi server attests the session as \"deleted\", not active".into()),
        ),
        (
            "{\"status\":\"known\",\"sessionId\":\"s\",\"rootRef\":\"aso/r1\",\"label\":\"x\",\"state\":\"stopped\"}\n",
            Err("pi server attests the session as \"stopped\", not active".into()),
        ),
        (
            "{\"status\":\"known\",\"sessionId\":\"s\",\"rootRef\":\"r1\",\"label\":\"x\",\"state\":\"active\"}\n",
            Err("pi server attested a session without a valid root reference".into()),
        ),
        (
            "{\"status\":\"known\",\"sessionId\":\"\",\"rootRef\":\"aso/r1\",\"label\":\"x\",\"state\":\"active\"}\n",
            Err("pi server attested a session without a session id".into()),
        ),
    ];
    for (reply, expected) in verified_cases {
        let (socket, server) = fake_server(reply);
        assert_eq!(trusting(&socket, 1).classify(42, 7), expected, "{reply}");
        assert_eq!(
            server.join().unwrap(),
            serde_json::json!({"pid": 42, "startTime": 7})
        );
    }
    for reply in ["{\"status\":\"error\"}\n", "not json\n", ""] {
        let (socket, server) = fake_server(reply);
        assert!(trusting(&socket, 1).classify(42, 7).is_err(), "{reply}");
        server.join().unwrap();
    }
    let unreachable = trusting("@pi-session-test-nobody-listens", 1);
    assert!(unreachable.classify(42, 7).is_err());
    assert_eq!(unreachable.attest(42, 7), None);
}

#[test]
fn classify_rejects_an_unverified_attestation_peer() {
    let (socket, server) = fake_server("{\"status\":\"unknown\"}\n");
    let real = PiServer::for_user(uid(), "/fake/pi".into(), Duration::from_secs(1));
    let checked = PiServer {
        attestation_socket: socket,
        ..real
    };
    assert!(checked.classify(42, 7).is_err());
    assert_eq!(checked.attest(42, 7), None);
    drop(server);
}

#[test]
fn an_invalid_generation_does_not_erase_process_attestation() {
    for (value, expected) in [
        ("0", Some(0)),
        ("7", Some(7)),
        ("null", None),
        (r#""7""#, None),
        ("-1", None),
        ("1.5", None),
        ("18446744073709551616", None),
    ] {
        let reply = format!(
            "{{\"status\":\"known\",\"sessionId\":\"s\",\"rootRef\":\"aso/r1\",\"label\":\"authd\",\"state\":\"active\",\"authsudoGeneration\":{value}}}\n"
        );
        let (socket, server) = fake_server(&reply);
        let session = trusting(&socket, 1).attest(42, 7).unwrap();
        assert_eq!(session.authsudo_generation, expected, "{value}");
        server.join().unwrap();
    }
}

#[test]
fn active_generation_is_some_only_for_a_verified_active_root_with_a_valid_generation() {
    for (reply, expected) in [
        ("{\"state\":\"active\",\"authsudoGeneration\":0}\n", Some(0)),
        ("{\"state\":\"active\",\"authsudoGeneration\":7}\n", Some(7)),
        (
            "{\"state\":\"active\",\"authsudoGeneration\":18446744073709551615}\n",
            Some(u64::MAX),
        ),
        ("{\"state\":\"active\"}\n", None),
        ("{\"state\":\"active\",\"authsudoGeneration\":null}\n", None),
        (
            "{\"state\":\"active\",\"authsudoGeneration\":\"7\"}\n",
            None,
        ),
        ("{\"state\":\"active\",\"authsudoGeneration\":-1}\n", None),
        ("{\"state\":\"active\",\"authsudoGeneration\":1.5}\n", None),
        ("{\"state\":\"active\",\"authsudoGeneration\":true}\n", None),
        ("{\"state\":\"active\",\"authsudoGeneration\":[]}\n", None),
        ("{\"state\":\"active\",\"authsudoGeneration\":{}}\n", None),
        (
            "{\"state\":\"active\",\"authsudoGeneration\":18446744073709551616}\n",
            None,
        ),
        ("{\"state\":\"archived\",\"authsudoGeneration\":0}\n", None),
        ("{\"state\":\"archived\",\"authsudoGeneration\":7}\n", None),
        ("{\"state\":\"archived\"}\n", None),
        ("{\"status\":\"error\"}\n", None),
        ("not json\n", None),
    ] {
        let (socket, server) = fake_server(reply);
        assert_eq!(
            trusting(&socket, 1).active_generation("aso/r1"),
            expected,
            "{reply}"
        );
        assert_eq!(
            server.join().unwrap(),
            serde_json::json!({"rootRef": "aso/r1"})
        );
    }
    assert_eq!(
        trusting("@pi-session-test-nobody-listens", 1).active_generation("aso/r1"),
        None
    );
}

#[test]
fn approval_sends_the_three_options_and_maps_the_answer() {
    for (choice, expected) in [
        (ALLOW_ONCE, Choice::Once),
        (ALLOW_SESSION, Choice::Session),
        (DENY, Choice::Deny),
    ] {
        let reply: &'static str = Box::leak(
            format!("{{\"status\":\"answered\",\"choice\":\"{choice}\"}}\n").into_boxed_str(),
        );
        let (socket, server) = fake_server(reply);
        let answer = trusting(&socket, 30).ask(&prompt(), &this_process());
        assert_eq!(answer, Ok(expected));
        assert_eq!(
            server.join().unwrap(),
            serde_json::json!({"pid": 42, "startTime": 7, "title": "Authorization Required",
                "message": "Run as root", "detail": "systemctl restart foo",
                "options": [ALLOW_ONCE, ALLOW_SESSION, DENY], "timeoutSecs": 30})
        );
    }
}

#[test]
fn a_menu_grant_offers_only_session_approval_or_denial() {
    for choice in [ALLOW_SESSION, DENY, ALLOW_ONCE] {
        let reply = Box::leak(
            format!("{{\"status\":\"answered\",\"choice\":\"{choice}\"}}\n").into_boxed_str(),
        );
        let (socket, server) = fake_server(reply);
        let result = trusting(&socket, 30).ask_session_grant(&prompt(), &this_process());
        assert_eq!(result.is_ok(), choice == ALLOW_SESSION);
        assert_eq!(
            server.join().unwrap()["options"],
            serde_json::json!([ALLOW_SESSION, DENY])
        );
    }
}

#[test]
fn approval_failures_are_errors() {
    for reply in [
        "{\"status\":\"timeout\"}\n",
        "{\"status\":\"cancelled\"}\n",
        "{\"status\":\"error\"}\n",
        "{\"status\":\"answered\",\"choice\":\"Sure\"}\n",
        "not json\n",
    ] {
        let (socket, server) = fake_server(reply);
        assert!(
            trusting(&socket, 30)
                .ask(&prompt(), &this_process())
                .is_err(),
            "{reply}"
        );
        server.join().unwrap();
    }
    let unreachable = trusting("@pi-session-test-nobody-listens", 30);
    assert!(unreachable.ask(&prompt(), &this_process()).is_err());
    assert_eq!(unreachable.attest(42, 7), None);
}

#[test]
fn a_peer_that_is_not_the_pi_binary_running_server_is_refused() {
    let (socket, server) = fake_server("{\"status\":\"unknown\"}\n");
    let real = PiServer::for_user(uid(), "/fake/pi".into(), Duration::from_secs(1));
    let checked = PiServer {
        attestation_socket: socket,
        ..real
    };
    assert_eq!(checked.attest(42, 7), None);
    drop(server);
}

#[test]
fn the_requesters_exit_withdraws_the_question() {
    let name = format!("pi-session-test-silent-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let listener = UnixListener::bind_addr(&address).unwrap();
    let mut child = std::process::Command::new("sleep")
        .arg("0.3")
        .spawn()
        .unwrap();
    let requester = PidMonitor::open(child.id()).unwrap();
    let server = trusting(&format!("@{name}"), 60);
    let started = Instant::now();
    let answer = server.ask(&prompt(), &requester);
    assert_eq!(
        answer,
        Err("the requester exited before the approval".into())
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    child.wait().unwrap();
    drop(listener);
}
