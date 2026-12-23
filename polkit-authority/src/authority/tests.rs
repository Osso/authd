use super::*;
use crate::grants::LIFETIME;
use rustix::process::{PidfdFlags, getpid, pidfd_open};

const KEEP: Implicit = Implicit::AuthAdmin { keep: true };
const SELF: Implicit = Implicit::AuthSelf { keep: false };
/// A uid that has no account.
const STRANGER: u32 = 4_000_000;

fn admin_uid() -> u32 {
    (1..2000)
        .find(|uid| is_admin(*uid))
        .expect("a wheel member")
}

fn action(id: &str, any: Implicit, inactive: Implicit, active: Implicit) -> (String, Action) {
    let action = Action {
        id: id.into(),
        message: "Do $(what)".into(),
        any,
        inactive,
        active,
        owners: vec!["unix-user:7".into()],
        implies: Vec::new(),
    };
    (id.into(), action)
}

fn actions() -> Actions {
    let mut actions = Actions::from([
        action("test.steps", Implicit::No, SELF, KEEP),
        action("test.open", Implicit::Yes, Implicit::Yes, Implicit::Yes),
        action("test.child", Implicit::No, Implicit::No, Implicit::No),
        action("test.grandchild", Implicit::No, Implicit::No, Implicit::No),
    ]);
    actions.get_mut("test.open").unwrap().implies = vec!["test.child".into()];
    actions.get_mut("test.child").unwrap().implies = vec!["test.grandchild".into()];
    actions
}

fn authority() -> Authority {
    Authority::new(ActionPool::installed(), "/nonexistent".into())
}

fn subject(uid: u32) -> Subject {
    let pidfd = pidfd_open(getpid(), PidfdFlags::empty()).unwrap();
    Subject {
        uid,
        uid_verified: true,
        in_admin_group: is_admin(uid),
        process: Some(Arc::new(Process::from_pidfd(pidfd, uid).unwrap())),
        bus_name: None,
    }
}

fn session(uid: u32, local: bool, active: bool) -> Option<Session> {
    Some(Session {
        id: "4".into(),
        uid,
        local,
        active,
        wayland: true,
    })
}

fn question<'a>(
    action_id: &'a str,
    subject: &'a Subject,
    session: Option<Session>,
) -> Question<'a> {
    Question {
        action_id,
        subject,
        session,
        flags: 0,
    }
}

fn decide(authority: &Authority, question: &Question) -> Result<(Verdict, Details), Refusal> {
    let mut details = Details::new();
    let verdict = authority.decide(&actions(), question, &mut details)?;
    Ok((verdict, details))
}

#[test]
fn the_session_selects_the_default() {
    let subject = subject(STRANGER);
    let verdict = |session| {
        decide(&authority(), &question("test.steps", &subject, session))
            .unwrap()
            .0
    };
    assert_eq!(
        verdict(session(STRANGER, true, true)),
        Verdict::Challenge(KEEP)
    );
    assert_eq!(
        verdict(session(STRANGER, true, false)),
        Verdict::Challenge(SELF)
    );
    assert_eq!(verdict(session(STRANGER, false, true)), Verdict::Refused);
    assert_eq!(verdict(None), Verdict::Refused);
}

#[test]
fn root_is_authorized_unless_the_caller_wants_a_check() {
    let root = subject(0);
    let mut question = question("test.child", &root, None);
    let (verdict, details) = decide(&authority(), &question).unwrap();
    assert_eq!((verdict, details.len()), (Verdict::Authorized, 0));

    question.action_id = "test.steps";
    question.flags = ALWAYS_CHECK;
    assert_eq!(decide(&authority(), &question).unwrap().0, Verdict::Refused);

    question.action_id = "test.missing";
    question.flags = 0;
    let unknown = Refusal::UnknownAction("test.missing".into());
    assert_eq!(decide(&authority(), &question), Err(unknown));
}

#[test]
fn an_authorized_action_implies_one_level() {
    let subject = subject(STRANGER);
    let verdict = |id| {
        decide(&authority(), &question(id, &subject, None))
            .unwrap()
            .0
    };
    assert_eq!(verdict("test.child"), Verdict::Authorized);
    assert_eq!(verdict("test.grandchild"), Verdict::Refused);
}

#[test]
fn a_grant_covers_one_action_process_and_session() {
    let admin = admin_uid();
    let authority = authority();
    let subject = subject(admin);
    let id = authority.add_grant(Grant {
        action_id: "test.steps".into(),
        process: Arc::clone(subject.process.as_ref().unwrap()),
        session_id: "4".into(),
        admin: Some(admin),
    });
    let active = || session(admin, true, true);
    let verdict = |question: &Question| decide(&authority, question).unwrap();

    let (granted, details) = verdict(&question("test.steps", &subject, active()));
    assert_eq!(granted, Verdict::Authorized);
    assert_eq!(details["polkit.temporary_authorization_id"], id);

    let other_session = active().map(|session| Session {
        id: "5".into(),
        ..session
    });
    let refused = [
        question("test.steps", &subject, other_session),
        question("test.steps", &subject, None),
        question("test.grandchild", &subject, active()),
    ];
    assert_eq!(verdict(&refused[0]).0, Verdict::Challenge(KEEP));
    assert_eq!(verdict(&refused[1]).0, Verdict::Refused);
    assert_eq!(verdict(&refused[2]).0, Verdict::Refused);
    authority.remove_grant(&id);
    let again = verdict(&question("test.steps", &subject, active())).0;
    assert_eq!(again, Verdict::Challenge(KEEP));
}

#[test]
fn a_grant_ends_after_its_lifetime_or_with_the_admin_membership() {
    let subject = subject(STRANGER);
    let process = subject.process.as_ref().unwrap();
    let now = Instant::now();
    let find = |admin, at| {
        let mut grants = Grants::default();
        let grant = Grant {
            action_id: "test.steps".into(),
            process: Arc::clone(process),
            session_id: "4".into(),
            admin,
        };
        grants.add(grant, now);
        grants.find("test.steps", process, "4", at).is_some()
    };
    assert!(find(None, now));
    assert!(!find(None, now + LIFETIME));
    assert!(!find(Some(STRANGER), now));
}

#[test]
fn only_root_and_owners_ask_about_others_or_pass_details() {
    let mut subject = subject(1000);
    let details = Details::from([("polkit.message".to_string(), "spoof".to_string())]);
    let trusted = |caller, subject: &Subject, details: &Details| {
        let question = question("test.steps", subject, None);
        require_trusted_caller(&actions(), caller, &question, details).is_ok()
    };
    assert!(trusted(1000, &subject, &Details::new()));
    assert!(!trusted(1000, &subject, &details));
    assert!(!trusted(1001, &subject, &Details::new()));
    assert!(trusted(0, &subject, &details));
    assert!(trusted(7, &subject, &details));
    subject.uid_verified = false;
    assert!(!trusted(1000, &subject, &Details::new()));
}

#[test]
fn the_dialog_needs_a_local_wayland_session_of_an_entitled_user() {
    let admin = admin_uid();
    let subject = subject(STRANGER);
    let operator = |implicit, session| {
        dialog_operator(implicit, &question("test.steps", &subject, session))
            .map(|session| session.uid)
    };
    assert_eq!(operator(KEEP, session(admin, true, true)), Some(admin));
    assert_eq!(operator(KEEP, session(admin, false, true)), None);
    assert_eq!(operator(KEEP, session(STRANGER, true, true)), None);
    assert_eq!(
        operator(SELF, session(STRANGER, true, true)),
        Some(STRANGER)
    );
    assert_eq!(operator(SELF, session(admin, true, true)), None);
    assert_eq!(operator(KEEP, None), None);
    let tty = session(admin, true, true).map(|session| Session {
        wayland: false,
        ..session
    });
    assert_eq!(operator(KEEP, tty), None);
}

#[test]
fn the_message_is_expanded_once() {
    let details = Details::from([("what".to_string(), "$(what) it".to_string())]);
    let action = &actions()["test.steps"];
    assert_eq!(dialog_message(action, &details), "Do $(what) it");
    assert_eq!(dialog_message(action, &Details::new()), "Do $(what)");
    let details = Details::from([("polkit.message".to_string(), "Mount $(x".to_string())]);
    assert_eq!(dialog_message(action, &details), "Mount ");
}
