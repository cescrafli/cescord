#[cfg(not(windows))]
compile_error!("CesCord targets Windows exclusively.");

pub mod audio;
pub mod core;
pub mod markdown_parser;
pub mod net;
pub mod store;

use std::sync::{Arc, RwLock};

pub type WakeupSlot = Arc<RwLock<Option<Arc<dyn Fn() + Send + Sync>>>>;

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
