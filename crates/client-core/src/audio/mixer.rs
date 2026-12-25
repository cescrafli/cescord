//! Non-RT jitter & ADPCM decoder worker acting as the sole owner/writer of peer slots.

use crate::audio::codec::{
    StreamingResampler, VOICE_FRAME_SAMPLES, VOICE_SAMPLE_RATE, decode_adpcm_frame,
    is_valid_audio_rate, resample_linear,
};
use crate::audio::jitter::AdaptiveJitterBuffer;
use crate::audio::synth::synthesize_effect;
use crate::audio::{DecodedVoiceEvent, SharedAudioState};
use cescord_proto::{MAX_ADPCM_FRAME_BYTES, UserId, VoicePayloadKind};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const FEED_CHUNK_24K: usize = VOICE_FRAME_SAMPLES / 2; // 10 ms cadence
const SOUNDBOARD_COOLDOWN: Duration = Duration::from_millis(1200);

struct PeerMixState {
    slot_idx: usize,
    jitter: AdaptiveJitterBuffer,
    resampler_in: StreamingResampler,
    resampler_out: StreamingResampler,
    last_rate: u32,
}

pub fn spawn_mixer_worker(
    shared: Arc<SharedAudioState>,
    out_rate: u32,
    rx: Receiver<DecodedVoiceEvent>,
) -> Result<JoinHandle<()>, String> {
    std::thread::Builder::new()
        .name("cescord-audio-mix".into())
        .spawn(move || mixer_loop(shared, out_rate, rx))
        .map_err(|e| format!("Mixer worker failed: {e}"))
}

fn mixer_loop(shared: Arc<SharedAudioState>, out_rate: u32, rx: Receiver<DecodedVoiceEvent>) {
    let mut peers: HashMap<UserId, PeerMixState> = HashMap::new();
    let mut sb_cooldowns: HashMap<UserId, Instant> = HashMap::new();
    let mut temp_24k = Vec::<f32>::with_capacity(FEED_CHUNK_24K * 2);
    let mut out_pcm = Vec::<f32>::with_capacity((out_rate as usize / 50).max(512));
    let mut in_resampled = Vec::<f32>::with_capacity(VOICE_FRAME_SAMPLES * 2);
    let cadence = Duration::from_millis(10);
    let mut next_tick = Instant::now() + cadence;

    while !shared.shutdown.load(Ordering::Acquire) {
        let now_ms = shared.elapsed_ms();
        while let Ok(ev) = rx.try_recv() {
            if shared.deafened.load(Ordering::Relaxed) {
                continue;
            }
            match ev.kind {
                VoicePayloadKind::AdpcmFrame {
                    sample_rate,
                    pred_sample,
                    step_index,
                    data,
                } => {
                    if !is_valid_audio_rate(sample_rate) || data.len() > MAX_ADPCM_FRAME_BYTES {
                        continue;
                    }
                    let slot_idx = assign_or_find_peer_slot(&shared, ev.sender_id, now_ms);
                    let raw = decode_adpcm_frame(pred_sample, step_index, &data);
                    let state = peers.entry(ev.sender_id).or_insert_with(|| PeerMixState {
                        slot_idx,
                        jitter: AdaptiveJitterBuffer::default(),
                        resampler_in: StreamingResampler::default(),
                        resampler_out: StreamingResampler::default(),
                        last_rate: sample_rate,
                    });
                    state.slot_idx = slot_idx;
                    if state.last_rate != sample_rate {
                        state.resampler_in.reset();
                        state.last_rate = sample_rate;
                    }
                    state.resampler_in.process_into(
                        &raw,
                        sample_rate,
                        VOICE_SAMPLE_RATE,
                        &mut in_resampled,
                    );
                    let owned_frame = std::mem::take(&mut in_resampled);
                    state
                        .jitter
                        .push_sequenced(ev.sender_instance_id, ev.seq, owned_frame);
                    in_resampled.reserve(VOICE_FRAME_SAMPLES * 2);
                }
                VoicePayloadKind::Soundboard(effect) => {
                    let now_inst = Instant::now();
                    if let Some(prev) = sb_cooldowns.get(&ev.sender_id)
                        && now_inst.duration_since(*prev) < SOUNDBOARD_COOLDOWN
                    {
                        continue;
                    }
                    sb_cooldowns.insert(ev.sender_id, now_inst);
                    let _ = assign_or_find_peer_slot(&shared, ev.sender_id, now_ms);
                    let pcm = synthesize_effect(effect);
                    let resampled = resample_linear(&pcm, VOICE_SAMPLE_RATE, out_rate);
                    shared.remote_sb_ring.push_slice(&resampled);
                }
                VoicePayloadKind::EndOfSpeech => {
                    if let Some(state) = peers.get_mut(&ev.sender_id) {
                        state.jitter.mark_end_of_speech();
                    }
                }
            }
        }

        let target_ring_lead = (out_rate as usize / 25).max(512);
        let deafened = shared.deafened.load(Ordering::Relaxed);
        let mut drop_peers = Vec::new();

        for (&uid, state) in &mut peers {
            let slot = &shared.peer_slots[state.slot_idx];
            if slot.user_id.load(Ordering::Relaxed) != uid {
                drop_peers.push(uid);
                continue;
            }
            if !deafened {
                let avail = slot.ring.available_read();
                if avail < target_ring_lead {
                    state.jitter.pull_samples(FEED_CHUNK_24K, &mut temp_24k);
                    let skew = state.jitter.suggested_skew();
                    state.resampler_out.process_into_with_skew(
                        &temp_24k,
                        VOICE_SAMPLE_RATE,
                        out_rate,
                        skew,
                        &mut out_pcm,
                    );
                    slot.ring.push_slice(&out_pcm);
                }
            }
            // Run stale speaker timeout cleanup even while deafened so inactive slots never stick.
            let last = slot.last_heard_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last) > 5000 {
                slot.ring.request_clear();
                slot.user_id.store(0, Ordering::Release);
                drop_peers.push(uid);
            }
        }
        for uid in drop_peers {
            peers.remove(&uid);
        }
        sb_cooldowns.retain(|_, t| t.elapsed() < Duration::from_secs(30));

        let now_inst = Instant::now();
        if next_tick > now_inst {
            std::thread::sleep(next_tick - now_inst);
        }
        next_tick += cadence;
        if next_tick + Duration::from_millis(40) < Instant::now() {
            next_tick = Instant::now() + cadence;
        }
    }
}

/// Exclusive single-writer slot allocator (only invoked inside `mixer_loop`).
fn assign_or_find_peer_slot(shared: &SharedAudioState, user_id: UserId, now_ms: u64) -> usize {
    for (idx, slot) in shared.peer_slots.iter().enumerate() {
        if slot.user_id.load(Ordering::Relaxed) == user_id {
            slot.last_heard_ms.store(now_ms, Ordering::Relaxed);
            return idx;
        }
    }
    for (idx, slot) in shared.peer_slots.iter().enumerate() {
        if slot.user_id.load(Ordering::Relaxed) == 0 {
            slot.ring.request_clear();
            slot.last_heard_ms.store(now_ms, Ordering::Relaxed);
            slot.user_id.store(user_id, Ordering::Release);
            return idx;
        }
    }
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
        .last_heard_ms
        .store(now_ms, Ordering::Relaxed);
    shared.peer_slots[oldest_idx]
        .user_id
        .store(user_id, Ordering::Release);
    oldest_idx
}
