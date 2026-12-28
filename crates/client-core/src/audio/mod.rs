#[cfg(all(windows, feature = "desktop-runtime"))]
pub mod capture;
pub mod codec;
#[cfg(all(windows, feature = "desktop-runtime"))]
pub mod device;
pub mod jitter;
#[cfg(all(windows, feature = "desktop-runtime"))]
pub mod mixer;
#[cfg(all(windows, feature = "desktop-runtime"))]
pub mod playback;
pub mod ringbuf;
pub mod synth;
pub mod vad;

#[cfg(all(windows, feature = "desktop-runtime"))]
pub use device::list_audio_devices;

#[cfg(all(windows, feature = "desktop-runtime"))]
use self::capture::open_capture_pipeline;
#[cfg(all(windows, feature = "desktop-runtime"))]
use self::codec::{VOICE_SAMPLE_RATE, resample_linear};
#[cfg(all(windows, feature = "desktop-runtime"))]
use self::mixer::spawn_mixer_worker;
#[cfg(all(windows, feature = "desktop-runtime"))]
use self::playback::open_playback_stream;
#[cfg(all(windows, feature = "desktop-runtime"))]
use self::ringbuf::SpscRing;
#[cfg(all(windows, feature = "desktop-runtime"))]
use self::synth::synthesize_effect;
#[cfg(all(windows, feature = "desktop-runtime"))]
use cescord_proto::{ChannelId, SoundEffect, UserId, VoicePayloadKind};
#[cfg(all(windows, feature = "desktop-runtime"))]
use cpal::Stream;
#[cfg(all(windows, feature = "desktop-runtime"))]
use cpal::traits::DeviceTrait;
#[cfg(all(windows, feature = "desktop-runtime"))]
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
#[cfg(all(windows, feature = "desktop-runtime"))]
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
#[cfg(all(windows, feature = "desktop-runtime"))]
use std::thread::JoinHandle;
#[cfg(all(windows, feature = "desktop-runtime"))]
use std::time::Instant;
#[cfg(all(windows, feature = "desktop-runtime"))]
use tokio::sync::mpsc;

#[cfg(all(windows, feature = "desktop-runtime"))]
pub const MAX_PEER_SLOTS: usize = 16;

#[cfg(all(windows, feature = "desktop-runtime"))]
#[derive(Clone, Debug)]
pub struct DecodedVoiceEvent {
    pub sender_id: UserId,
    pub sender_instance_id: u64,
    pub channel_id: ChannelId,
    pub seq: u64,
    pub kind: VoicePayloadKind,
}

#[cfg(all(windows, feature = "desktop-runtime"))]
pub struct PeerAudioSlot {
    pub user_id: AtomicU64,
    pub last_heard_ms: AtomicU64,
    pub ring: SpscRing,
}

#[cfg(all(windows, feature = "desktop-runtime"))]
pub struct SharedAudioState {
    epoch: Instant,
    pub shutdown: AtomicBool,
    pub muted: AtomicBool,
    pub deafened: AtomicBool,
    pub push_to_talk: AtomicBool,
    pub ptt_pressed: AtomicBool,
    pub mic_test: AtomicBool,
    pub mic_gain_bits: AtomicU32,
    pub vad_threshold_bits: AtomicU32,
    pub local_level_bits: AtomicU32,
    pub local_speaking: AtomicBool,
    pub capture_error: AtomicBool,
    pub playback_error: AtomicBool,
    pub mic_raw_ring: SpscRing,
    pub loopback_ring: SpscRing,
    pub local_sb_ring: SpscRing,
    pub remote_sb_ring: SpscRing,
    pub peer_slots: Vec<PeerAudioSlot>,
    local_sb_guard: Mutex<()>,
    pub last_stream_error: Mutex<Option<String>>,
}

#[cfg(all(windows, feature = "desktop-runtime"))]
impl SharedAudioState {
    fn new(out_rate: u32) -> Self {
        let cap = (out_rate as usize).max(VOICE_SAMPLE_RATE as usize);
        let peer_slots = (0..MAX_PEER_SLOTS)
            .map(|_| PeerAudioSlot {
                user_id: AtomicU64::new(0),
                last_heard_ms: AtomicU64::new(0),
                ring: SpscRing::with_capacity(cap),
            })
            .collect();
        Self {
            epoch: Instant::now(),
            shutdown: AtomicBool::new(false),
            muted: AtomicBool::new(false),
            deafened: AtomicBool::new(false),
            push_to_talk: AtomicBool::new(false),
            ptt_pressed: AtomicBool::new(false),
            mic_test: AtomicBool::new(false),
            mic_gain_bits: AtomicU32::new(1.0f32.to_bits()),
            vad_threshold_bits: AtomicU32::new(0.015f32.to_bits()),
            local_level_bits: AtomicU32::new(0.0f32.to_bits()),
            local_speaking: AtomicBool::new(false),
            capture_error: AtomicBool::new(false),
            playback_error: AtomicBool::new(false),
            mic_raw_ring: SpscRing::with_capacity(96_000),
            loopback_ring: SpscRing::with_capacity(cap),
            local_sb_ring: SpscRing::with_capacity(cap * 2),
            remote_sb_ring: SpscRing::with_capacity(cap * 2),
            peer_slots,
            local_sb_guard: Mutex::new(()),
            last_stream_error: Mutex::new(None),
        }
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64 + 1
    }
}

#[cfg(all(windows, feature = "desktop-runtime"))]
pub struct WinMmTimerGuard(bool);

#[cfg(all(windows, feature = "desktop-runtime"))]
impl WinMmTimerGuard {
    fn acquire() -> Self {
        // SAFETY: Balanced WinMM `timeBeginPeriod(1)` / `timeEndPeriod(1)` call pair on active voice session.
        let ok = unsafe { windows_sys::Win32::Media::timeBeginPeriod(1) == 0 };
        Self(ok)
    }
}

#[cfg(all(windows, feature = "desktop-runtime"))]
impl Drop for WinMmTimerGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                windows_sys::Win32::Media::timeEndPeriod(1);
            }
        }
    }
}

/// Lock-free handle delivering decoded remote voice directly to the OS mixer thread
/// without depending on GUI event-loop redraws.
#[cfg(all(windows, feature = "desktop-runtime"))]
#[derive(Clone)]
pub struct VoiceAudioSink {
    shared: Arc<SharedAudioState>,
    mixer_tx: std_mpsc::SyncSender<DecodedVoiceEvent>,
}

#[cfg(all(windows, feature = "desktop-runtime"))]
impl VoiceAudioSink {
    pub fn push(&self, payload: DecodedVoiceEvent) {
        if !self.shared.deafened.load(Ordering::Relaxed) {
            let _ = self.mixer_tx.try_send(payload);
        }
    }
}

#[cfg(all(windows, feature = "desktop-runtime"))]
pub struct VoiceEngine {
    shared: Arc<SharedAudioState>,
    out_rate: u32,
    _input_stream: Option<Stream>,
    _output_stream: Option<Stream>,
    capture_thread: Option<JoinHandle<()>>,
    mixer_thread: Option<JoinHandle<()>>,
    _timer_guard: WinMmTimerGuard,
    mixer_tx: std_mpsc::SyncSender<DecodedVoiceEvent>,
    pub status_message: String,
}

#[cfg(all(windows, feature = "desktop-runtime"))]
impl Drop for VoiceEngine {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::Release);
        if let Some(h) = self.capture_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.mixer_thread.take() {
            let _ = h.join();
        }
    }
}

#[cfg(all(windows, feature = "desktop-runtime"))]
impl VoiceEngine {
    pub fn start(outgoing_tx: mpsc::Sender<VoicePayloadKind>) -> Self {
        Self::start_with_devices(outgoing_tx, None, None)
    }

    pub fn start_with_devices(
        outgoing_tx: mpsc::Sender<VoicePayloadKind>,
        input_name: Option<&str>,
        output_name: Option<&str>,
    ) -> Self {
        let host = cpal::default_host();
        let probed_rate = self::device::pick_output_device(&host, output_name)
            .and_then(|d| d.default_output_config().ok())
            .map(|c| c.sample_rate())
            .filter(|&r| self::codec::is_valid_audio_rate(r))
            .unwrap_or(VOICE_SAMPLE_RATE);

        let shared = Arc::new(SharedAudioState::new(probed_rate));
        let mut notes = Vec::new();

        let (output_stream, out_rate) =
            match open_playback_stream(&host, output_name, Arc::clone(&shared)) {
                Ok((s, rate)) => (Some(s), rate),
                Err(e) => {
                    notes.push(format!("Speaker: {e}"));
                    (None, VOICE_SAMPLE_RATE)
                }
            };

        let (input_stream, capture_thread) = match open_capture_pipeline(
            &host,
            input_name,
            Arc::clone(&shared),
            out_rate,
            outgoing_tx,
        ) {
            Ok((s, h)) => (Some(s), Some(h)),
            Err(e) => {
                notes.push(format!("Mic: {e}"));
                (None, None)
            }
        };

        let _timer_guard = WinMmTimerGuard::acquire();
        let (mixer_tx, mixer_rx) = std_mpsc::sync_channel(256);
        let mixer_thread = spawn_mixer_worker(Arc::clone(&shared), out_rate, mixer_rx).ok();

        let status_message = if notes.is_empty() {
            "Audio active (Lock-Free SPSC + Sequence Jitter E2EE)".into()
        } else {
            notes.join(" | ")
        };

        Self {
            shared,
            out_rate,
            _input_stream: input_stream,
            _output_stream: output_stream,
            capture_thread,
            mixer_thread,
            _timer_guard,
            mixer_tx,
            status_message,
        }
    }

    pub fn audio_sink(&self) -> VoiceAudioSink {
        VoiceAudioSink {
            shared: Arc::clone(&self.shared),
            mixer_tx: self.mixer_tx.clone(),
        }
    }

    pub fn has_input_stream(&self) -> bool {
        self._input_stream.is_some()
    }

    pub fn has_output_stream(&self) -> bool {
        self._output_stream.is_some()
    }

    pub fn active_peer_slots(&self) -> Vec<UserId> {
        self.shared
            .peer_slots
            .iter()
            .filter_map(|slot| {
                let uid = slot.user_id.load(Ordering::Acquire);
                (uid != 0).then_some(uid)
            })
            .collect()
    }

    pub fn has_stream_error(&self) -> bool {
        self.shared.capture_error.load(Ordering::Acquire)
            || self.shared.playback_error.load(Ordering::Acquire)
    }

    pub fn last_stream_error(&self) -> Option<String> {
        self.shared
            .last_stream_error
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }
}

#[cfg(all(windows, feature = "desktop-runtime"))]
pub(crate) fn record_stream_error(
    shared: &SharedAudioState,
    kind: &str,
    flag: &AtomicBool,
    err: cpal::Error,
) {
    // Transient OS discontinuity/underrun notifications are recoverable; keep streams alive.
    if err.kind() == cpal::ErrorKind::Xrun {
        return;
    }
    if let Ok(mut g) = shared.last_stream_error.lock() {
        *g = Some(format!("{kind} WASAPI error: {err}"));
    }
    flag.store(true, Ordering::Release);
}

#[cfg(all(windows, feature = "desktop-runtime"))]
impl VoiceEngine {
    pub fn set_muted(&self, muted: bool) {
        self.shared.muted.store(muted, Ordering::Relaxed);
        if muted {
            self.shared.local_speaking.store(false, Ordering::Relaxed);
            self.shared
                .local_level_bits
                .store(0.0f32.to_bits(), Ordering::Relaxed);
        }
    }

    pub fn set_deafened(&self, deafened: bool) {
        self.shared.deafened.store(deafened, Ordering::Relaxed);
        if deafened {
            for slot in &self.shared.peer_slots {
                slot.ring.request_clear();
            }
            self.shared.local_sb_ring.request_clear();
            self.shared.remote_sb_ring.request_clear();
        }
    }

    pub fn set_push_to_talk(&self, enabled: bool) {
        self.shared.push_to_talk.store(enabled, Ordering::Relaxed);
    }

    pub fn set_ptt_pressed(&self, pressed: bool) {
        self.shared.ptt_pressed.store(pressed, Ordering::Relaxed);
    }

    pub fn set_mic_test(&self, enabled: bool) {
        self.shared.mic_test.store(enabled, Ordering::Relaxed);
        if !enabled {
            self.shared.loopback_ring.request_clear();
        }
    }

    pub fn set_mic_gain(&self, gain: f32) {
        self.shared
            .mic_gain_bits
            .store(gain.clamp(0.2, 3.0).to_bits(), Ordering::Relaxed);
    }

    pub fn set_vad_threshold(&self, thresh: f32) {
        self.shared
            .vad_threshold_bits
            .store(thresh.clamp(0.002, 0.2).to_bits(), Ordering::Relaxed);
    }

    pub fn local_mic_level(&self) -> f32 {
        f32::from_bits(self.shared.local_level_bits.load(Ordering::Relaxed))
    }

    pub fn is_local_speaking(&self) -> bool {
        self.shared.local_speaking.load(Ordering::Relaxed)
    }

    pub fn any_activity(&self) -> bool {
        if self.shared.local_speaking.load(Ordering::Relaxed) {
            return true;
        }
        let now = self.shared.elapsed_ms();
        self.shared.peer_slots.iter().any(|slot| {
            slot.user_id.load(Ordering::Relaxed) != 0
                && now.saturating_sub(slot.last_heard_ms.load(Ordering::Relaxed)) < 260
        })
    }

    pub fn is_user_speaking(&self, user_id: UserId) -> bool {
        let now = self.shared.elapsed_ms();
        self.shared.peer_slots.iter().any(|slot| {
            slot.user_id.load(Ordering::Relaxed) == user_id
                && now.saturating_sub(slot.last_heard_ms.load(Ordering::Relaxed)) < 260
        })
    }

    pub fn play_local_soundboard(&self, effect: SoundEffect) {
        if self.shared.deafened.load(Ordering::Relaxed) {
            return;
        }
        let samples = synthesize_effect(effect);
        let resampled = resample_linear(&samples, VOICE_SAMPLE_RATE, self.out_rate);
        if let Ok(_guard) = self.shared.local_sb_guard.lock() {
            self.shared.local_sb_ring.push_slice(&resampled);
        }
    }

    /// Enqueues incoming remote audio into the bounded mixer channel; drops on overflow
    /// without mutating `peer_slots` atomics directly (mixer owns all slot assignments).
    pub fn push_remote_payload(&self, payload: DecodedVoiceEvent) {
        if self.shared.deafened.load(Ordering::Relaxed) {
            return;
        }
        let _ = self.mixer_tx.try_send(payload);
    }
}
