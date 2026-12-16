use crate::storage::schema::now_unix_ms;
use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use tokio::sync::mpsc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecurityEventKind {
    HandshakeRateLimited,
    ConnectionCapReached,
    AuthFailed,
    EquivocationRejected,
    EpochCollision,
    SlowConsumerEvicted,
    UserKicked,
    UserUnbanned,
    RoleUpdated,
    ActionRateLimited,
}

impl SecurityEventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HandshakeRateLimited => "HandshakeRateLimited",
            Self::ConnectionCapReached => "ConnectionCapReached",
            Self::AuthFailed => "AuthFailed",
            Self::EquivocationRejected => "EquivocationRejected",
            Self::EpochCollision => "EpochCollision",
            Self::SlowConsumerEvicted => "SlowConsumerEvicted",
            Self::UserKicked => "UserKicked",
            Self::UserUnbanned => "UserUnbanned",
            Self::RoleUpdated => "RoleUpdated",
            Self::ActionRateLimited => "ActionRateLimited",
        }
    }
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
    file_tx: Option<mpsc::Sender<String>>,
}

impl Default for SecurityAuditLog {
    fn default() -> Self {
        Self {
            max_entries: 512,
            entries: Mutex::new(VecDeque::with_capacity(64)),
            file_tx: None,
        }
    }
}

impl SecurityAuditLog {
    pub fn with_jsonl_file(path: PathBuf) -> Self {
        let (tx, mut rx) = mpsc::channel::<String>(512);
        std::thread::Builder::new()
            .name("cescord-audit-log".into())
            .spawn(move || {
                let mut file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .ok();
                while let Some(line) = rx.blocking_recv() {
                    if let Some(f) = file.as_mut()
                        && writeln!(f, "{line}").is_ok()
                    {
                        let _ = f.flush();
                        continue;
                    }
                    let _ = writeln!(std::io::stderr(), "[AUDIT] {line}");
                }
            })
            .ok();

        Self {
            max_entries: 512,
            entries: Mutex::new(VecDeque::with_capacity(64)),
            file_tx: Some(tx),
        }
    }

    pub fn record(&self, kind: SecurityEventKind, detail: impl Into<String>) {
        let unix_ms = now_unix_ms();
        let detail_str = detail.into();
        if let Some(tx) = &self.file_tx {
            let line = format!(
                "{{\"unix_ms\":{},\"kind\":\"{}\",\"detail\":\"{}\"}}",
                unix_ms,
                kind.as_str(),
                escape_json(&detail_str)
            );
            let _ = tx.try_send(line);
        }
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= self.max_entries {
                guard.pop_front();
            }
            guard.push_back(SecurityAuditEvent {
                unix_ms,
                kind,
                detail: detail_str,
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

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}
