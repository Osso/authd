use super::*;

const ROOT: &str = "aso/r1";

/// The worker remains active. Its root can be archived or restored while a prompt is open.
fn fixture(
    choice: &str,
    generation: u64,
    archive_during_prompt: bool,
    root_active: bool,
) -> FakePi {
    let mut pi = FakePi::start(None, answered(choice));
    let (address, listener) = listen("generation");
    pi.attest = address;
    let asked = Arc::clone(&pi.asked);
    serve(listener, move |request| {
        let restored = archive_during_prompt && asked.load(Ordering::SeqCst) > 0;
        let current = generation + u64::from(restored);
        if request.get("rootRef").is_some() {
            if !root_active {
                return r#"{"state":"archived"}"#.into();
            }
            return serde_json::json!({"state":"active", "authsudoGeneration":current}).to_string();
        }
        serde_json::json!({"status":"known", "sessionId":"s", "rootRef":ROOT,
            "label":"probe", "state":"active", "authsudoGeneration":current})
        .to_string()
    });
    pi
}

fn approve(pi: &FakePi, path: &Path, child: &Requester, menu: bool) -> bool {
    let sessions = pi.sessions(path);
    if !menu {
        return is_success(sessions.confirm(child.id(), "authsudo id"));
    }
    let (uid, start) = pi_session::requester(child.id()).unwrap();
    let action = PiGrantAction::Grant(child.id(), start);
    matches!(
        sessions.manage_for_server(&(sessions.server)(uid), uid, ROOT, action),
        Ok(true)
    )
}

fn listed(pi: &FakePi, path: &Path, uid: u32) -> bool {
    let sessions = pi.sessions(path);
    sessions
        .manage_for_server(&(sessions.server)(uid), uid, ROOT, PiGrantAction::List)
        .unwrap()
}

#[test]
fn menu_and_command_grants_survive_restart_but_not_archive_and_restore() {
    let child = requester();
    let (uid, _) = pi_session::requester(child.id()).unwrap();
    for menu in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("grants.json");
        let original = fixture(pi_session::ALLOW_SESSION, 0, false, true);
        assert!(approve(&original, &state, &child, menu));
        assert!(listed(&original, &state, uid));
        assert!(is_success(
            original
                .sessions(&state)
                .confirm(child.id(), "authsudo -u allison id")
        ));
        assert_eq!(original.asked(), 1);

        // No contact with authd between archive and restore. The root ID stays the same.
        let restored = fixture(pi_session::DENY, 1, false, true);
        assert!(!listed(&restored, &state, uid));
        assert!(matches!(
            restored.sessions(&state).confirm(child.id(), "authsudo id"),
            Some(AuthResponse::ConfirmationDeclined)
        ));
        assert_eq!(restored.asked(), 1);
        let fresh = fixture(pi_session::ALLOW_SESSION, 1, false, true);
        assert!(approve(&fresh, &state, &child, menu));
        assert_eq!(fresh.asked(), 1);
        assert!(listed(&fresh, &state, uid));
        assert!(!listed(
            &fixture(pi_session::DENY, 2, false, true),
            &state,
            uid
        ));
    }
}

#[test]
fn archive_then_restore_during_approval_rejects_both_answers() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let child = requester();
    for menu in [false, true] {
        let pi = fixture(pi_session::ALLOW_SESSION, 0, true, true);
        assert!(!approve(&pi, &state, &child, menu));
        assert_eq!(pi.asked(), 1);
        assert!(!state.exists());
    }
}

#[test]
fn a_live_descendant_cannot_approve_a_grant_for_an_archived_root() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("grants.json");
    let pi = fixture(pi_session::ALLOW_SESSION, 1, false, false);
    assert!(matches!(
        pi.sessions(&state).confirm(requester().id(), "authsudo id"),
        Some(AuthResponse::ConfirmationUnavailable)
    ));
    assert!(!state.exists());
}
