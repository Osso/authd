use std::process::Command;

#[test]
fn non_setuid_invocation_fails_before_running_the_target() {
    let current_uid = Command::new("id").arg("-u").output().expect("run id -u");
    if String::from_utf8_lossy(&current_uid.stdout).trim() == "0" {
        return;
    }

    let output = Command::new(env!("CARGO_BIN_EXE_authsudo"))
        .args(["/bin/sh", "-c", "exit 42"])
        .output()
        .expect("run authsudo");

    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "authsudo: not privileged\n"
    );
}
