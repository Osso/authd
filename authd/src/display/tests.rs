use super::*;
use std::process::{Child, Command, Stdio};
use tempfile::TempDir;
use tokio::net::UnixListener;

fn state(session: &str) -> TempDir {
    let state = tempfile::tempdir().unwrap();
    for dir in ["seats", "sessions"] {
        fs::create_dir(state.path().join(dir)).unwrap();
    }
    fs::write(state.path().join("seats/seat0"), "IS_SEAT0=1\nACTIVE=4\n").unwrap();
    fs::write(state.path().join("sessions/4"), session).unwrap();
    state
}

#[test]
fn the_screen_session_needs_the_right_user_and_a_controller() {
    let read_as = |uid, session| screen_session(state(session).path(), uid);
    let read = |session| read_as(1000, session);
    let expected = ScreenSession {
        id: "4".into(),
        controller: ":1.64".into(),
    };
    assert_eq!(read("UID=1000\nCONTROLLER=:1.64\n").as_ref(), Ok(&expected));
    assert_eq!(read_as(0, "UID=1000\nCONTROLLER=:1.64\n"), Ok(expected));
    assert!(read_as(0, "UID=1000\n").is_err());
    assert!(read("UID=1000\n").is_err());
    assert!(read("UID=1000\nCONTROLLER=\n").is_err());
    assert!(read("UID=900\nCONTROLLER=:1.64\n").is_err());
}

#[test]
fn no_active_session_is_an_error() {
    let state = state("UID=1000\nCONTROLLER=:1.64\n");
    fs::write(state.path().join("seats/seat0"), "IS_SEAT0=1\n").unwrap();
    assert!(screen_session(state.path(), 1000).is_err());
}

/// The credentials that the kernel gives for a process that listens on this socket.
async fn credentials_of(path: &Path) -> ConnectionCredentials {
    let (mut read, _write) = UnixStream::connect(path).await.unwrap().into_split();
    read.peer_credentials().await.unwrap()
}

/// Another process that listens on the socket.
fn listener(path: &Path) -> Child {
    let code = "import socket, sys, time; s = socket.socket(socket.AF_UNIX); \
                s.bind(sys.argv[1]); s.listen(); print(flush=True); time.sleep(60)";
    let mut child = Command::new("python3")
        .args(["-c", code])
        .arg(path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let output = child.stdout.take().unwrap();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(output), &mut line).unwrap();
    child
}

#[tokio::test]
async fn only_a_socket_of_the_compositor_process_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let [compositor, second, other] = ["a", "b", "c"].map(|name| dir.path().join(name));
    let _compositor = UnixListener::bind(&compositor).unwrap();
    let _second = UnixListener::bind(&second).unwrap();
    let mut other_process = listener(&other);

    let process = credentials_of(&compositor).await;
    assert!(connect_to_process(&compositor, &process).await.is_ok());
    assert!(connect_to_process(&second, &process).await.is_ok());
    let error = connect_to_process(&other, &process).await.unwrap_err();
    assert!(error.ends_with("does not belong to the compositor of the screen"));
    other_process.kill().unwrap();
    other_process.wait().unwrap();
    assert!(connect_to_process(&other, &process).await.is_err());
}

#[tokio::test]
async fn another_process_with_the_same_pid_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let [compositor, other] = ["a", "b"].map(|name| dir.path().join(name));
    let _compositor = UnixListener::bind(&compositor).unwrap();
    let mut other_process = listener(&other);
    let other_credentials = credentials_of(&other).await;
    let other_pidfd = other_credentials.process_fd().unwrap().as_fd();
    let same_pid = ConnectionCredentials::default()
        .set_process_id(std::process::id())
        .set_process_fd(other_pidfd.try_clone_to_owned().unwrap().into());
    assert!(connect_to_process(&compositor, &same_pid).await.is_err());
    other_process.kill().unwrap();
    other_process.wait().unwrap();
}
