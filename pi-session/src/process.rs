//! The `/proc` facts used to trust a peer or name a requester.

use std::fs;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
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
            executable: fs::read_link(&exe).ok()?,
            executable_device: metadata.dev(),
            executable_inode: metadata.ino(),
        })
    }
}

/// `/proc/<pid>/stat` field 22, after the parenthesized command name.
pub fn start_time(stat: &str) -> Option<u64> {
    let after_name = &stat[stat.rfind(')')? + 2..];
    after_name.split_whitespace().nth(19)?.parse().ok()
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

/// Whether the live peer of `stream` is `binary server` running as `uid`.
pub(crate) fn is_pi_server(stream: &UnixStream, uid: u32, binary: &Path) -> bool {
    let Ok(peer) = socket_peercred(stream) else {
        return false;
    };
    let Ok(pid) = u32::try_from(peer.pid.as_raw_pid()) else {
        return false;
    };
    let Some(before) = ProcessIdentity::read_stable(pid) else {
        return false;
    };
    let is_server = fs::read(format!("/proc/{pid}/cmdline"))
        .is_ok_and(|args| args.split(|byte| *byte == 0).nth(1) == Some(b"server"));
    peer.uid.as_raw() == uid
        && before.uid == uid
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
        let status = "Name:\tauthsudo\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(real_uid(status), Some(1000));
    }

    #[test]
    fn this_process_reads_as_its_own_requester() {
        let (uid, start) = requester(std::process::id()).unwrap();
        assert_eq!(uid, rustix::process::getuid().as_raw());
        assert!(start > 0);
    }
}
