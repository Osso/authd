//! Temporary authorizations after a `*_keep` confirmation.

use crate::process::Process;
use crate::rules::is_admin;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const LIFETIME: Duration = Duration::from_secs(300);

pub struct Grant {
    pub action_id: String,
    pub process: Arc<Process>,
    /// Session of the process. The grant is void when the session has ended.
    pub session_id: String,
    /// Administrator who confirmed, for the `auth_admin_keep` actions.
    pub admin: Option<u32>,
}

struct StoredGrant {
    id: String,
    expires: Instant,
    grant: Grant,
}

#[derive(Default)]
pub struct Grants {
    count: u64,
    stored: Vec<StoredGrant>,
}

impl Grants {
    pub fn add(&mut self, grant: Grant, now: Instant) -> String {
        self.count += 1;
        let id = format!("tmpauthz{}", self.count);
        self.stored.push(StoredGrant {
            id: id.clone(),
            expires: now + LIFETIME,
            grant,
        });
        id
    }

    pub fn find(
        &self,
        action_id: &str,
        process: &Process,
        session_id: &str,
        now: Instant,
    ) -> Option<&str> {
        let found = self.stored.iter().find(|stored| {
            let grant = &stored.grant;
            now < stored.expires
                && grant.action_id == action_id
                && grant.session_id == session_id
                && grant.admin.is_none_or(is_admin)
                && grant.process.shares_authorization_with(process)
        })?;
        Some(&found.id)
    }

    pub fn remove(&mut self, id: &str) {
        self.stored.retain(|stored| stored.id != id);
    }
}
