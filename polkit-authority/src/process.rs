//! Processes that ask or are asked about, protected against pid reuse.

use rustix::fd::{AsRawFd, OwnedFd};
use rustix::param::clock_ticks_per_second;
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use std::fs;
use std::os::unix::fs::MetadataExt;

/// Facts from `/proc` that stay available after the process has exited.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Facts {
    parent_pid: u32,
    /// Device number of the controlling terminal, 0 without one.
    tty: u32,
    start_time: u64,
    cgroup: String,
}

#[derive(Debug)]
pub struct Process {
    /// Absent when the client named the process by pid and start time.
    pidfd: Option<OwnedFd>,
    pid: u32,
    uid: u32,
    facts: Facts,
    parent: Option<OwnedFd>,
}

impl Process {
    pub fn from_pidfd(pidfd: OwnedFd, uid: u32) -> Result<Self, String> {
        let pid = pid_of_pidfd(&pidfd).ok_or("process has exited")?;
        let process = Self::read(pid, uid, Some(pidfd))?;
        match process.live_pid() {
            Some(_) => Ok(process),
            None => Err("process has exited".into()),
        }
    }

    /// `start_time` 0 means the process that has `pid` now.
    pub fn from_pid(pid: u32, start_time: u64, uid: u32) -> Result<Self, String> {
        let process = Self::read(pid, uid, None)?;
        if start_time != 0 && process.facts.start_time != start_time {
            return Err(format!("process with PID {pid} has been replaced"));
        }
        Ok(process)
    }

    fn read(pid: u32, uid: u32, pidfd: Option<OwnedFd>) -> Result<Self, String> {
        let facts = Facts::read(pid).ok_or_else(|| format!("no process with PID {pid}"))?;
        let parent = open_pidfd(facts.parent_pid);
        Ok(Self {
            pidfd,
            pid,
            uid,
            facts,
            parent,
        })
    }

    /// The pid while the process still runs.
    pub fn live_pid(&self) -> Option<u32> {
        match &self.pidfd {
            Some(pidfd) => pid_of_pidfd(pidfd),
            None => {
                (Facts::read(self.pid)?.start_time == self.facts.start_time).then_some(self.pid)
            }
        }
    }

    pub fn uid(&self) -> u32 {
        self.uid
    }

    pub fn cgroup(&self) -> &str {
        &self.facts.cgroup
    }

    /// The real uid of the running process.
    pub fn current_uid(&self) -> Option<u32> {
        let uid = real_uid(self.pid)?;
        self.live_pid()?;
        Some(uid)
    }

    /// Whether an authorization of `self` also covers `other`: the same process, or a process
    /// that the same live parent started on the same terminal and in the same cgroup.
    pub fn shares_authorization_with(&self, other: &Self) -> bool {
        self.uid == other.uid && (self.is_same_process(other) || self.is_sibling(other))
    }

    fn is_same_process(&self, other: &Self) -> bool {
        self.facts.start_time == other.facts.start_time
            && self
                .live_pid()
                .is_some_and(|pid| other.live_pid() == Some(pid))
    }

    fn is_sibling(&self, other: &Self) -> bool {
        let both_pinned = self.pidfd.is_some() && other.pidfd.is_some();
        both_pinned && self.facts.has_same_origin(&other.facts) && self.parent_shares_terminal()
    }

    fn parent_shares_terminal(&self) -> bool {
        let Some(parent) = &self.parent else {
            return false;
        };
        let facts = pid_of_pidfd(parent).and_then(Facts::read);
        facts.is_some_and(|facts| facts.tty == self.facts.tty && facts.cgroup == self.facts.cgroup)
            && pid_of_pidfd(parent).is_some()
    }
}

impl Facts {
    fn read(pid: u32) -> Option<Self> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let cgroups = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        let cgroup = cgroups.lines().find_map(|line| line.strip_prefix("0::"))?;
        Self::parse(&stat, cgroup)
    }

    fn parse(stat: &str, cgroup: &str) -> Option<Self> {
        // The command name is in parentheses and can contain spaces and parentheses.
        let fields: Vec<_> = stat.rsplit_once(") ")?.1.split(' ').collect();
        Some(Self {
            parent_pid: fields.get(1)?.parse().ok()?,
            tty: fields.get(4)?.parse::<i32>().ok()?.cast_unsigned(),
            start_time: fields.get(19)?.parse().ok()?,
            cgroup: cgroup.to_string(),
        })
    }

    fn has_same_origin(&self, other: &Self) -> bool {
        let same_parent = self.parent_pid > 1 && self.parent_pid == other.parent_pid;
        let same_terminal = self.tty != 0 && self.tty == other.tty;
        let oldest_start = self.start_time.min(other.start_time);
        same_parent
            && same_terminal
            && self.cgroup == other.cgroup
            && terminal_created_before(self.tty, oldest_start).unwrap_or(false)
    }
}

/// A terminal number can be used again, so the terminal must be older than the processes.
fn terminal_created_before(tty: u32, start_time: u64) -> Option<bool> {
    let number = ((tty & 0xfff0_0000) >> 12) | (tty & 0xff);
    let terminal = fs::metadata(format!("/dev/pts/{number}")).ok()?;
    let ticks = clock_ticks_per_second();
    let created = u64::try_from(terminal.ctime())
        .ok()?
        .checked_sub(boot_time()?)?;
    let created_ticks = created * ticks
        + (u64::try_from(terminal.ctime_nsec()).ok()? * ticks).div_ceil(1_000_000_000);
    Some(created_ticks <= start_time)
}

fn boot_time() -> Option<u64> {
    let stat = fs::read_to_string("/proc/stat").ok()?;
    let line = stat.lines().find_map(|line| line.strip_prefix("btime "))?;
    line.trim().parse().ok()
}

fn open_pidfd(pid: u32) -> Option<OwnedFd> {
    let pid = Pid::from_raw(i32::try_from(pid).ok()?)?;
    pidfd_open(pid, PidfdFlags::empty()).ok()
}

/// The pid behind `pidfd`, or `None` after the process was reaped.
fn pid_of_pidfd(pidfd: &OwnedFd) -> Option<u32> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd())).ok()?;
    let pid = info.lines().find_map(|line| line.strip_prefix("Pid:"))?;
    pid.trim().parse().ok().filter(|pid| *pid > 0)
}

pub fn real_uid(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let uids = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
    uids.split_whitespace().next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command};

    fn sleeper() -> Child {
        Command::new("sleep").arg("60").spawn().unwrap()
    }

    fn pinned(pid: u32) -> Process {
        Process::from_pidfd(open_pidfd(pid).unwrap(), 1000).unwrap()
    }

    #[test]
    fn a_process_ends_with_its_pid_and_start_time() {
        let mut child = sleeper();
        let start_time = Facts::read(child.id()).unwrap().start_time;
        let by_fd = pinned(child.id());
        let by_pid = Process::from_pid(child.id(), start_time, 1000).unwrap();
        assert!(by_fd.shares_authorization_with(&by_pid));
        assert!(Process::from_pid(child.id(), start_time + 1, 1000).is_err());

        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(by_fd.live_pid(), None);
        assert_eq!(by_pid.live_pid(), None);
        assert!(!by_fd.shares_authorization_with(&by_pid));
    }

    #[test]
    fn processes_without_a_common_terminal_do_not_share() {
        let mut children = [sleeper(), sleeper()];
        let mut processes = children.each_ref().map(|child| pinned(child.id()));
        for process in &mut processes {
            process.facts.tty = 0;
        }
        assert!(!processes[0].shares_authorization_with(&processes[1]));
        for child in &mut children {
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }

    #[test]
    fn the_command_name_cannot_forge_stat_fields() {
        let tail = "S 7 1 1 34817 1 0 0 0 0 0 0 0 0 0 0 0 1 0 4242 0";
        let facts = Facts::parse(&format!("9 (a) S 1 1 (b)) {tail}"), "/x").unwrap();
        assert_eq!(
            (facts.parent_pid, facts.tty, facts.start_time),
            (7, 34817, 4242)
        );
    }
}
