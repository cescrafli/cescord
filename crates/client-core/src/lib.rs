pub mod audio;
#[cfg(windows)]
pub mod core;
pub mod markdown_parser;
#[cfg(windows)]
pub mod net;
#[cfg(windows)]
pub mod store;

#[cfg(windows)]
use std::sync::{Arc, RwLock};

#[cfg(windows)]
pub type WakeupSlot = Arc<RwLock<Option<Arc<dyn Fn() + Send + Sync>>>>;

#[cfg(windows)]
pub fn notify_wakeup_slot(slot: &WakeupSlot) {
    if let Ok(guard) = slot.read()
        && let Some(cb) = guard.as_ref()
    {
        cb();
    }
}

pub fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
