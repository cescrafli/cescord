pub mod audio;
#[cfg(all(windows, feature = "desktop-runtime"))]
pub mod core;
#[cfg(feature = "image-decode")]
pub mod image_guard;
pub mod markdown_parser;
#[cfg(all(windows, feature = "desktop-runtime"))]
pub mod net;
#[cfg(all(windows, feature = "desktop-runtime"))]
pub mod store;

pub use zeroize::Zeroizing;

#[cfg(all(windows, feature = "desktop-runtime"))]
use std::sync::{Arc, RwLock};

#[cfg(all(windows, feature = "desktop-runtime"))]
pub type WakeupSlot = Arc<RwLock<Option<Arc<dyn Fn() + Send + Sync>>>>;

#[cfg(all(windows, feature = "desktop-runtime"))]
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
