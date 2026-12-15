use crate::storage::schema::now_unix_ms;
use std::collections::VecDeque;
use std::sync::Mutex;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecurityEventKind {
    HandshakeRateLimited,
    ConnectionCapReached,
    AuthFailed,
    EquivocationRejected,
    EpochCollision,
    SlowConsumerEvicted,
    UserKicked,
}

#[derive(Clone, Debug)]
pub struct SecurityAuditEvent {
    pub unix_ms: u64,
    pub kind: SecurityEventKind,
    pub detail: String,
}

pub struct SecurityAuditLog {
    max_entries: usize,
    entries: Mutex<VecDeque<SecurityAuditEvent>>,
}

impl Default for SecurityAuditLog {
    fn default() -> Self {
        Self {
            max_entries: 512,
            entries: Mutex::new(VecDeque::with_capacity(64)),
        }
    }
}

impl SecurityAuditLog {
    pub fn record(&self, kind: SecurityEventKind, detail: impl Into<String>) {
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= self.max_entries {
                guard.pop_front();
            }
            guard.push_back(SecurityAuditEvent {
                unix_ms: now_unix_ms(),
                kind,
                detail: detail.into(),
            });
        }
    }

    pub fn snapshot(&self) -> Vec<SecurityAuditEvent> {
        self.entries
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }
}
