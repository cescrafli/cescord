//! Non-RT jitter & ADPCM decoder worker feeding lock-free `SpscRing` output peer slots.

use crate::audio::codec::{
    VOICE_FRAME_SAMPLES, VOICE_SAMPLE_RATE, decode_adpcm_frame, resample_linear,
};
use crate::audio::jitter::AdaptiveJitterBuffer;
use crate::audio::synth::synthesize_effect;
use crate::audio::{DecodedVoiceEvent, SharedAudioState};
use cescord_proto::{UserId, VoicePayloadKind};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::thread::JoinHandle;
use std::time::Duration;

const FEED_CHUNK_24K: usize = VOICE_FRAME_SAMPLES / 2; // 10 ms cadence

pub fn spawn_mixer_worker(
    shared: Arc<SharedAudioState>,
    out_rate: u32,
    rx: Receiver<DecodedVoiceEvent>,
) -> Result<JoinHandle<()>, String> {
    std::thread::Builder::new()
        .name("cescord-audio-mix".into())
        .spawn(move || mixer_loop(shared, out_rate, rx))
        .map_err(|e| format!("Worker mixer gagal: {e}"))
}

fn mixer_loop(shared: Arc<SharedAudioState>, out_rate: u32, rx: Receiver<DecodedVoiceEvent>) {
    let mut jitters: HashMap<UserId, (usize, AdaptiveJitterBuffer)> = HashMap::new();
    let mut temp_24k = Vec::<f32>::with_capacity(FEED_CHUNK_24K * 2);

    while !shared.shutdown.load(Ordering::Acquire) {
        while let Ok(ev) = rx.try_recv() {
            if shared.deafened.load(Ordering::Relaxed) {
                continue;
            }
            let slot_idx = assign_or_find_peer_slot(&shared, ev.sender_id);
            match ev.kind {
                VoicePayloadKind::AdpcmFrame {
                    sample_rate,
                    pred_sample,
                    step_index,
                    data,
                } => {
                    let raw = decode_adpcm_frame(pred_sample, step_index, &data);
                    let resampled = resample_linear(&raw, sample_rate, VOICE_SAMPLE_RATE);
                    let entry = jitters
                        .entry(ev.sender_id)
                        .or_insert_with(|| (slot_idx, AdaptiveJitterBuffer::default()));
                    entry.0 = slot_idx;
                    entry.1.push_decoded(&resampled);
                }
                VoicePayloadKind::Soundboard(effect) => {
                    let pcm = synthesize_effect(effect);
                    let resampled = resample_linear(&pcm, VOICE_SAMPLE_RATE, out_rate);
                    shared.remote_sb_ring.push_slice(&resampled);
                }
            }
        }

        let target_ring_lead = (out_rate as usize / 25).max(512); // keep ~40 ms ready in RT ring
        let mut drop_peers = Vec::new();
        for (&uid, (slot_idx, jb)) in &mut jitters {
            if shared.deafened.load(Ordering::Relaxed) {
                continue;
            }
            let slot = &shared.peer_slots[*slot_idx];
            if slot.user_id.load(Ordering::Relaxed) != uid {
                drop_peers.push(uid);
                continue;
            }
            let avail = slot.ring.available_read();
            if avail < target_ring_lead {
                jb.pull_samples(FEED_CHUNK_24K, &mut temp_24k);
                let out_pcm = resample_linear(&temp_24k, VOICE_SAMPLE_RATE, out_rate);
                slot.ring.push_slice(&out_pcm);
            }
            let now_ms = shared.elapsed_ms();
            let last = slot.last_heard_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last) > 5000 {
                slot.user_id.store(0, Ordering::Release);
                slot.ring.request_clear();
                drop_peers.push(uid);
            }
        }
        for uid in drop_peers {
            jitters.remove(&uid);
        }

        std::thread::sleep(Duration::from_millis(10));
    }
}

fn assign_or_find_peer_slot(shared: &SharedAudioState, user_id: UserId) -> usize {
    for (idx, slot) in shared.peer_slots.iter().enumerate() {
        if slot.user_id.load(Ordering::Relaxed) == user_id {
            return idx;
        }
    }
    for (idx, slot) in shared.peer_slots.iter().enumerate() {
        if slot.user_id.load(Ordering::Relaxed) == 0 {
            slot.ring.request_clear();
            slot.user_id.store(user_id, Ordering::Release);
            return idx;
        }
    }
    // Evict stalest speaker slot when all 16 simultaneous speaker slots are occupied.
    let mut oldest_idx = 0;
    let mut oldest_ms = u64::MAX;
    for (idx, slot) in shared.peer_slots.iter().enumerate() {
        let t = slot.last_heard_ms.load(Ordering::Relaxed);
        if t < oldest_ms {
            oldest_ms = t;
            oldest_idx = idx;
        }
    }
    shared.peer_slots[oldest_idx].ring.request_clear();
    shared.peer_slots[oldest_idx]
        .user_id
        .store(user_id, Ordering::Release);
    oldest_idx
}
