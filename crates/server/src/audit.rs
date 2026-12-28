use crate::storage::schema::now_unix_ms;
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

pub const MAX_AUDIT_FILE_BYTES: u64 = 5 * 1024 * 1024;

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
    AuditDropped,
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
            Self::AuditDropped => "AuditDropped",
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
    file_tx: Mutex<Option<mpsc::Sender<String>>>,
    worker_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
    dropped_count: Arc<AtomicU64>,
}

impl Default for SecurityAuditLog {
    fn default() -> Self {
        Self {
            max_entries: 512,
            entries: Mutex::new(VecDeque::with_capacity(64)),
            file_tx: Mutex::new(None),
            worker_handle: Mutex::new(None),
            dropped_count: Arc::new(AtomicU64::new(0)),
        }
    }
}

fn rotate_if_oversized(path: &Path, max_bytes: u64, file: &mut Option<fs::File>) {
    let cur_len = file
        .as_ref()
        .and_then(|f| f.metadata().ok())
        .map(|m| m.len())
        .or_else(|| fs::metadata(path).ok().map(|m| m.len()))
        .unwrap_or(0);
    if cur_len < max_bytes {
        return;
    }
    *file = None;
    let rotated = PathBuf::from(format!("{}.1", path.display()));
    let _ = fs::remove_file(&rotated);
    if fs::rename(path, &rotated).is_err() {
        let fallback = PathBuf::from(format!("{}.1.{}", path.display(), std::process::id()));
        if fs::rename(path, &fallback).is_err() {
            // If antivirus holds both files open on Windows, truncate in place to bound disk growth.
            *file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(path)
                .ok();
            return;
        }
    }
    *file = OpenOptions::new().create(true).append(true).open(path).ok();
}

impl SecurityAuditLog {
    pub fn with_jsonl_file(path: PathBuf) -> Self {
        Self::with_jsonl_file_max_bytes(path, MAX_AUDIT_FILE_BYTES)
    }

    pub fn with_jsonl_file_max_bytes(path: PathBuf, max_bytes: u64) -> Self {
        let (tx, mut rx) = mpsc::channel::<String>(512);
        let dropped = Arc::new(AtomicU64::new(0));
        let dropped_worker = Arc::clone(&dropped);
        let handle = std::thread::Builder::new()
            .name("cescord-audit-log".into())
            .spawn(move || {
                let mut file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .ok();
                while let Some(line) = rx.blocking_recv() {
                    if file.is_none() {
                        file = OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(&path)
                            .ok();
                    }
                    let lost = dropped_worker.swap(0, Ordering::AcqRel);
                    if lost > 0 {
                        rotate_if_oversized(&path, max_bytes, &mut file);
                        let summary = format!(
                            "{{\"unix_ms\":{},\"kind\":\"{}\",\"detail\":\"Dropped {} audit log entries due to backpressure\"}}",
                            now_unix_ms(),
                            SecurityEventKind::AuditDropped.as_str(),
                            lost
                        );
                        if let Some(f) = file.as_mut() {
                            if writeln!(f, "{summary}").is_ok() {
                                let _ = f.flush();
                            } else {
                                file = None;
                                let _ = writeln!(std::io::stderr(), "[AUDIT] {summary}");
                            }
                        } else {
                            let _ = writeln!(std::io::stderr(), "[AUDIT] {summary}");
                        }
                    }
                    rotate_if_oversized(&path, max_bytes, &mut file);
                    if let Some(f) = file.as_mut() {
                        if writeln!(f, "{line}").is_ok() {
                            let _ = f.flush();
                            continue;
                        }
                        file = None;
                    }
                    let _ = writeln!(std::io::stderr(), "[AUDIT] {line}");
                }
            })
            .ok();

        Self {
            max_entries: 512,
            entries: Mutex::new(VecDeque::with_capacity(64)),
            file_tx: Mutex::new(Some(tx)),
            worker_handle: Mutex::new(handle),
            dropped_count: dropped,
        }
    }

    pub fn flush_and_close(&self) {
        if let Ok(mut tx_guard) = self.file_tx.lock() {
            tx_guard.take();
        }
        if let Ok(mut h_guard) = self.worker_handle.lock()
            && let Some(h) = h_guard.take()
        {
            let _ = h.join();
        }
    }

    pub fn record(&self, kind: SecurityEventKind, detail: impl Into<String>) {
        let unix_ms = now_unix_ms();
        let detail_str = detail.into();
        if let Ok(tx_guard) = self.file_tx.lock()
            && let Some(tx) = tx_guard.as_ref()
        {
            let line = format!(
                "{{\"unix_ms\":{},\"kind\":\"{}\",\"detail\":\"{}\"}}",
                unix_ms,
                kind.as_str(),
                escape_json(&detail_str)
            );
            if tx.try_send(line).is_err() {
                self.dropped_count.fetch_add(1, Ordering::Relaxed);
            }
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

    pub fn dropped_count(&self) -> u64 {
        self.dropped_count.load(Ordering::Relaxed)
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
