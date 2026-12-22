//! The `/proc` facts used to trust a peer or name a requester.

use std::fs;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use rustix::net::sockopt::socket_peercred;
use rustix::process::{Pid, PidfdFlags, pidfd_open};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProcessIdentity {
    /// Real UID from `/proc/<pid>/status`; a setuid process keeps its caller's.
    pub(crate) uid: u32,
    pub(crate) start_time: u64,
    pub(crate) executable: PathBuf,
    executable_device: u64,
    executable_inode: u64,
}

impl ProcessIdentity {
    /// Two equal reads, so a PID reused in between is not trusted.
    pub(crate) fn read_stable(pid: u32) -> Option<Self> {
        let first = Self::read(pid)?;
        (Self::read(pid)? == first).then_some(first)
    }

    fn read(pid: u32) -> Option<Self> {
        let dir = PathBuf::from("/proc").join(pid.to_string());
        let exe = dir.join("exe");
        let metadata = fs::metadata(&exe).ok()?;
        Some(Self {
            uid: real_uid(&fs::read_to_string(dir.join("status")).ok()?)?,
            start_time: start_time(&fs::read_to_string(dir.join("stat")).ok()?)?,
            executable: strip_deleted_suffix(fs::read_link(&exe).ok()?),
            executable_device: metadata.dev(),
            executable_inode: metadata.ino(),
        })
    }
}

/// The installed path of a process whose binary was replaced after it started:
/// `/proc/<pid>/exe` then reads `<path> (deleted)`. The Secrets Broker
/// compares the same way.
fn strip_deleted_suffix(path: PathBuf) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    match bytes.strip_suffix(b" (deleted)") {
        Some(trimmed) => PathBuf::from(std::ffi::OsStr::from_bytes(trimmed)),
        None => path,
    }
}

/// `/proc/<pid>/stat` field 22, after the parenthesized command name.
pub fn start_time(stat: &str) -> Option<u64> {
    let after_name = &stat[stat.rfind(')')? + 2..];
    after_name.split_whitespace().nth(19)?.parse().ok()
}

/// `/proc/<pid>/stat` field 4.
fn parent_pid(stat: &str) -> Option<u32> {
    let after_name = &stat[stat.rfind(')')? + 2..];
    after_name.split_whitespace().nth(1)?.parse().ok()
}

fn real_uid(status: &str) -> Option<u32> {
    let line = status.lines().find(|line| line.starts_with("Uid:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// Real UID and start time of `pid`.
pub fn requester(pid: u32) -> Option<(u32, u64)> {
    let identity = ProcessIdentity::read_stable(pid)?;
    Some((identity.uid, identity.start_time))
}

/// The user a root process works for: the real UID of `pid` or of its nearest non-root
/// ancestor. It only selects which pi server to ask; that server must attest `pid` itself.
pub fn invoking_uid(mut pid: u32) -> Option<u32> {
    while pid > 1 {
        let dir = PathBuf::from("/proc").join(pid.to_string());
        let uid = real_uid(&fs::read_to_string(dir.join("status")).ok()?)?;
        if uid != 0 {
            return Some(uid);
        }
        pid = parent_pid(&fs::read_to_string(dir.join("stat")).ok()?)?;
    }
    None
}

/// Whether the live peer of `stream` is `binary server` running as `uid`.
pub(crate) fn is_pi_server(stream: &UnixStream, uid: u32, binary: &Path) -> bool {
    let Ok(peer) = socket_peercred(stream) else {
        return false;
    };
    let Ok(pid) = u32::try_from(peer.pid.as_raw_pid()) else {
        return false;
    };
    peer.uid.as_raw() == uid && is_server_process(pid, uid, binary)
}

pub(crate) fn is_server_process(pid: u32, uid: u32, binary: &Path) -> bool {
    let Some(before) = ProcessIdentity::read_stable(pid) else {
        return false;
    };
    let is_server = fs::read(format!("/proc/{pid}/cmdline"))
        .is_ok_and(|args| args.split(|byte| *byte == 0).nth(1) == Some(b"server"));
    before.uid == uid
        && before.executable == binary
        && is_server
        && ProcessIdentity::read_stable(pid).as_ref() == Some(&before)
}

/// A pidfd that becomes readable when the process exits.
pub struct PidMonitor {
    fd: OwnedFd,
}

impl PidMonitor {
    #[must_use]
    pub fn open(pid: u32) -> Option<Self> {
        let pid = Pid::from_raw(i32::try_from(pid).ok()?)?;
        Some(Self {
            fd: pidfd_open(pid, PidfdFlags::empty()).ok()?,
        })
    }
}

impl AsFd for PidMonitor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_and_status_fields_parse_around_spaces_in_the_command_name() {
        let stat = "42 (a b) c) S 1 42 42 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 987654 0";
        assert_eq!(start_time(stat), Some(987_654));
        assert_eq!(parent_pid(stat), Some(1));
        let status = "Name:\tauthsudo\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(real_uid(status), Some(1000));
    }

    /// 2026-12-11: aso's pi server kept running after its binary was
    /// replaced, and authd stopped attesting its sessions.
    #[test]
    fn a_replaced_binary_keeps_its_installed_path() {
        assert_eq!(
            strip_deleted_suffix("/home/osso/.local/bin/pi-rust (deleted)".into()),
            PathBuf::from("/home/osso/.local/bin/pi-rust")
        );
        assert_eq!(
            strip_deleted_suffix("/usr/bin/pi".into()),
            PathBuf::from("/usr/bin/pi")
        );
    }

    #[test]
    fn a_process_of_a_user_works_for_that_user_and_init_for_nobody() {
        let uid = rustix::process::getuid().as_raw();
        assert_ne!(uid, 0, "run the tests as a normal user");
        assert_eq!(invoking_uid(std::process::id()), Some(uid));
        assert_eq!(invoking_uid(1), None);
    }

    #[test]
    fn this_process_reads_as_its_own_requester() {
        let (uid, start) = requester(std::process::id()).unwrap();
        assert_eq!(uid, rustix::process::getuid().as_raw());
        assert!(start > 0);
    }
}
