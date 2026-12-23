//! Tells clients when an answer can be different: a policy file or a login session changed.
//! NetworkManager then reads the permissions of its clients again.

use crate::authority::Authority;
use crate::bus::{Change, announce_change};
use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
use rustix::io::Errno;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::path::Path;
use tokio::io::unix::AsyncFd;
use zbus::Connection;

pub struct Watch {
    inotify: AsyncFd<OwnedFd>,
    sessions: Option<i32>,
}

impl Watch {
    /// Watches the directories that exist now.
    pub fn new(policy_dirs: &[&Path], sessions: &Path) -> io::Result<Self> {
        let inotify = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)?;
        let removed_or_renamed = WatchFlags::DELETE | WatchFlags::MOVED_TO;
        let policy = removed_or_renamed | WatchFlags::MOVED_FROM | WatchFlags::CLOSE_WRITE;
        for dir in policy_dirs {
            add_watch(&inotify, dir, policy)?;
        }
        // logind writes each state file under another name and renames it.
        let sessions = add_watch(&inotify, sessions, removed_or_renamed)?;
        Ok(Self {
            inotify: AsyncFd::new(inotify)?,
            sessions,
        })
    }

    pub async fn announce(self, connection: &Connection, authority: &Authority) -> io::Result<()> {
        loop {
            let changes = self.next().await?;
            if changes.contains(&Change::Actions) {
                authority.forget_actions();
            }
            for change in changes {
                announce_change(connection, change).await;
            }
        }
    }

    /// Waits for events and gives each kind of change once.
    async fn next(&self) -> io::Result<Vec<Change>> {
        let mut changes = Vec::new();
        while changes.is_empty() {
            let mut ready = self.inotify.readable().await?;
            let mut buffer = [MaybeUninit::uninit(); 4096];
            let mut events = inotify::Reader::new(&self.inotify, &mut buffer);
            loop {
                let change = match events.next() {
                    Ok(event) if Some(event.wd()) == self.sessions => Change::Sessions,
                    Ok(_) => Change::Actions,
                    Err(Errno::AGAIN) => break,
                    Err(error) => return Err(error.into()),
                };
                if !changes.contains(&change) {
                    changes.push(change);
                }
            }
            ready.clear_ready();
        }
        Ok(changes)
    }
}

fn add_watch(inotify: &OwnedFd, dir: &Path, flags: WatchFlags) -> io::Result<Option<i32>> {
    match inotify::add_watch(inotify, dir, flags) {
        Ok(watch) => Ok(Some(watch)),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    async fn reports_files_changed_in_place_and_sessions() {
        let root = tempfile::tempdir().unwrap();
        let [policies, sessions] = ["actions", "sessions"].map(|name| root.path().join(name));
        fs::create_dir(&policies).unwrap();
        fs::create_dir(&sessions).unwrap();
        fs::write(policies.join("a.policy"), "old").unwrap();
        let missing = root.path().join("missing");
        let watch = Watch::new(&[&missing, &policies], &sessions).unwrap();

        fs::write(policies.join("a.policy"), "new").unwrap();
        assert_eq!(watch.next().await.unwrap(), [Change::Actions]);
        fs::write(root.path().join("4"), "").unwrap();
        fs::rename(root.path().join("4"), sessions.join("4")).unwrap();
        assert_eq!(watch.next().await.unwrap(), [Change::Sessions]);
    }
}
