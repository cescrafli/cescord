pub mod codec;
pub mod synth;

use crate::audio::codec::{
    AdpcmEncoder, VOICE_FRAME_SAMPLES, VOICE_SAMPLE_RATE, decode_adpcm_frame, resample_linear,
    rms_f32,
};
use crate::audio::synth::synthesize_effect;
use cescord_proto::{ChannelId, SoundEffect, UserId, VoicePayloadKind};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{Device, SampleFormat, Stream};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

const MAX_JITTER_SAMPLES: usize = VOICE_SAMPLE_RATE as usize;

#[derive(Clone, Debug)]
pub struct DecodedVoiceEvent {
    pub sender_id: UserId,
    pub channel_id: ChannelId,
    pub kind: VoicePayloadKind,
}

pub fn list_audio_devices() -> (Vec<String>, Vec<String>) {
    let host = cpal::default_host();
    let inputs = host
        .input_devices()
        .map(|devs| {
            devs.filter_map(|d| d.description().ok().map(|desc| desc.name().to_string()))
                .collect()
        })
        .unwrap_or_default();
    let outputs = host
        .output_devices()
        .map(|devs| {
            devs.filter_map(|d| d.description().ok().map(|desc| desc.name().to_string()))
                .collect()
        })
        .unwrap_or_default();
    (inputs, outputs)
}

struct SharedAudioState {
    muted: AtomicBool,
    deafened: AtomicBool,
    push_to_talk: AtomicBool,
    ptt_pressed: AtomicBool,
    mic_test: AtomicBool,
    mic_gain_bits: AtomicU32,
    vad_threshold_bits: AtomicU32,
    local_level_bits: AtomicU32,
    local_speaking: AtomicBool,
    peer_queues: Mutex<HashMap<UserId, VecDeque<f32>>>,
    peer_speaking: Mutex<HashMap<UserId, std::time::Instant>>,
    soundboard_queue: Mutex<VecDeque<f32>>,
    loopback_queue: Mutex<VecDeque<f32>>,
}

impl SharedAudioState {
    fn new() -> Self {
        Self {
            muted: AtomicBool::new(false),
            deafened: AtomicBool::new(false),
            push_to_talk: AtomicBool::new(false),
            ptt_pressed: AtomicBool::new(false),
            mic_test: AtomicBool::new(false),
            mic_gain_bits: AtomicU32::new(1.0f32.to_bits()),
            vad_threshold_bits: AtomicU32::new(0.015f32.to_bits()),
            local_level_bits: AtomicU32::new(0.0f32.to_bits()),
            local_speaking: AtomicBool::new(false),
            peer_queues: Mutex::new(HashMap::new()),
            peer_speaking: Mutex::new(HashMap::new()),
            soundboard_queue: Mutex::new(VecDeque::new()),
            loopback_queue: Mutex::new(VecDeque::new()),
        }
    }
}

pub struct VoiceEngine {
    shared: Arc<SharedAudioState>,
    _input_stream: Option<Stream>,
    _output_stream: Option<Stream>,
    pub status_message: String,
}

impl VoiceEngine {
    pub fn start(outgoing_tx: mpsc::Sender<VoicePayloadKind>) -> Self {
        Self::start_with_devices(outgoing_tx, None, None)
    }

    pub fn start_with_devices(
        outgoing_tx: mpsc::Sender<VoicePayloadKind>,
        input_name: Option<&str>,
        output_name: Option<&str>,
    ) -> Self {
        let shared = Arc::new(SharedAudioState::new());
        let host = cpal::default_host();

        let mut notes = Vec::new();
        let output_stream = match Self::open_output(&host, output_name, Arc::clone(&shared)) {
            Ok(s) => Some(s),
            Err(e) => {
                notes.push(format!("Speaker: {e}"));
                None
            }
        };
        let input_stream = match Self::open_input(&host, input_name, Arc::clone(&shared), outgoing_tx)
        {
            Ok(s) => Some(s),
            Err(e) => {
                notes.push(format!("Mic: {e}"));
                None
            }
        };

        let status_message = if notes.is_empty() {
            "Audio WASAPI aktif (24 kHz IMA-ADPCM E2EE)".into()
        } else {
            notes.join(" | ")
        };

        Self {
            shared,
            _input_stream: input_stream,
            _output_stream: output_stream,
            status_message,
        }
    }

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
        if deafened && let Ok(mut q) = self.shared.peer_queues.lock() {
            q.clear();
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
        if !enabled && let Ok(mut q) = self.shared.loopback_queue.lock() {
            q.clear();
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

    pub fn is_user_speaking(&self, user_id: UserId) -> bool {
        self.shared
            .peer_speaking
            .lock()
            .ok()
            .and_then(|m| m.get(&user_id).copied())
            .is_some_and(|ts| ts.elapsed().as_millis() < 260)
    }

    pub fn play_local_soundboard(&self, effect: SoundEffect) {
        if self.shared.deafened.load(Ordering::Relaxed) {
            return;
        }
        let samples = synthesize_effect(effect);
        if let Ok(mut q) = self.shared.soundboard_queue.lock() {
            q.extend(samples);
            while q.len() > MAX_JITTER_SAMPLES * 2 {
                q.pop_front();
            }
        }
    }

    pub fn push_remote_payload(&self, payload: DecodedVoiceEvent) {
        if self.shared.deafened.load(Ordering::Relaxed) {
            return;
        }
        match payload.kind {
            VoicePayloadKind::AdpcmFrame {
                sample_rate,
                pred_sample,
                step_index,
                data,
            } => {
                let raw = decode_adpcm_frame(pred_sample, step_index, &data);
                let resampled = resample_linear(&raw, sample_rate, VOICE_SAMPLE_RATE);
                if let Ok(mut queues) = self.shared.peer_queues.lock() {
                    let q = queues.entry(payload.sender_id).or_default();
                    q.extend(resampled);
                    while q.len() > MAX_JITTER_SAMPLES {
                        q.pop_front();
                    }
                }
                if let Ok(mut spk) = self.shared.peer_speaking.lock() {
                    spk.insert(payload.sender_id, std::time::Instant::now());
                }
            }
            VoicePayloadKind::Soundboard(effect) => {
                self.play_local_soundboard(effect);
                if let Ok(mut spk) = self.shared.peer_speaking.lock() {
                    spk.insert(payload.sender_id, std::time::Instant::now());
                }
            }
        }
    }

    fn pick_input_device(host: &cpal::Host, name: Option<&str>) -> Option<Device> {
        if let Some(target) = name
            && let Ok(mut devs) = host.input_devices()
            && let Some(found) = devs.find(|d| d.description().is_ok_and(|x| x.name() == target))
        {
            return Some(found);
        }
        host.default_input_device()
    }

    fn pick_output_device(host: &cpal::Host, name: Option<&str>) -> Option<Device> {
        if let Some(target) = name
            && let Ok(mut devs) = host.output_devices()
            && let Some(found) = devs.find(|d| d.description().is_ok_and(|x| x.name() == target))
        {
            return Some(found);
        }
        host.default_output_device()
    }

    fn open_input(
        host: &cpal::Host,
        input_name: Option<&str>,
        shared: Arc<SharedAudioState>,
        outgoing_tx: mpsc::Sender<VoicePayloadKind>,
    ) -> Result<Stream, String> {
        let device = Self::pick_input_device(host, input_name)
            .ok_or_else(|| "Tidak ada mikrofon terdeteksi".to_string())?;
        let supported = device
            .default_input_config()
            .map_err(|e| format!("Config mic gagal: {e}"))?;
        let sample_rate = supported.sample_rate();
        let channels = supported.channels() as usize;
        let fmt = supported.sample_format();
        let config: cpal::StreamConfig = supported.into();

        let encoder = Arc::new(Mutex::new((AdpcmEncoder::default(), Vec::<f32>::new())));
        let handle_mono = move |mono: &[f32]| {
            let testing = shared.mic_test.load(Ordering::Relaxed);
            if (shared.muted.load(Ordering::Relaxed) || shared.deafened.load(Ordering::Relaxed))
                && !testing
            {
                shared.local_speaking.store(false, Ordering::Relaxed);
                return;
            }
            let gain = f32::from_bits(shared.mic_gain_bits.load(Ordering::Relaxed));
            let resampled: Vec<f32> = resample_linear(mono, sample_rate, VOICE_SAMPLE_RATE)
                .into_iter()
                .map(|s| (s * gain).clamp(-1.0, 1.0))
                .collect();

            let Ok(mut guard) = encoder.lock() else {
                return;
            };
            let (ref mut adpcm, ref mut pending) = *guard;
            pending.extend_from_slice(&resampled);

            while pending.len() >= VOICE_FRAME_SAMPLES {
                let frame: Vec<f32> = pending.drain(..VOICE_FRAME_SAMPLES).collect();
                let level = rms_f32(&frame);
                shared
                    .local_level_bits
                    .store(level.to_bits(), Ordering::Relaxed);

                let thresh = f32::from_bits(shared.vad_threshold_bits.load(Ordering::Relaxed));
                let active_ptt = !shared.push_to_talk.load(Ordering::Relaxed)
                    || shared.ptt_pressed.load(Ordering::Relaxed);
                let speaking = active_ptt && level >= thresh;
                shared.local_speaking.store(speaking, Ordering::Relaxed);

                if testing && let Ok(mut lb) = shared.loopback_queue.lock() {
                    lb.extend(frame.iter().copied());
                    while lb.len() > MAX_JITTER_SAMPLES {
                        lb.pop_front();
                    }
                }

                if speaking && !testing {
                    let pcm_i16: Vec<i16> = frame
                        .iter()
                        .map(|&s| (s * 32767.0).clamp(-32768.0, 32767.0) as i16)
                        .collect();
                    let (pred_sample, step_index, data) = adpcm.encode_frame(&pcm_i16);
                    let _ = outgoing_tx.try_send(VoicePayloadKind::AdpcmFrame {
                        sample_rate: VOICE_SAMPLE_RATE,
                        pred_sample,
                        step_index,
                        data,
                    });
                }
            }
        };

        let err_fn = |_| {};
        let stream = match fmt {
            SampleFormat::F32 => device.build_input_stream(
                config,
                move |data: &[f32], _| {
                    let mut mono = Vec::with_capacity(data.len() / channels.max(1));
                    for frame in data.chunks(channels.max(1)) {
                        let sum: f32 = frame.iter().copied().sum();
                        mono.push(sum / frame.len() as f32);
                    }
                    handle_mono(&mono);
                },
                err_fn,
                None,
            ),
            SampleFormat::I16 => device.build_input_stream(
                config,
                move |data: &[i16], _| {
                    let mut mono = Vec::with_capacity(data.len() / channels.max(1));
                    for frame in data.chunks(channels.max(1)) {
                        let sum: f32 = frame.iter().map(|&s| s as f32 / 32768.0).sum();
                        mono.push(sum / frame.len() as f32);
                    }
                    handle_mono(&mono);
                },
                err_fn,
                None,
            ),
            other => {
                return Err(format!("Format sampel mic {other:?} belum didukung"));
            }
        }
        .map_err(|e| format!("Stream mic gagal: {e}"))?;

        stream.play().map_err(|e| format!("Start mic gagal: {e}"))?;
        Ok(stream)
    }

    fn open_output(
        host: &cpal::Host,
        output_name: Option<&str>,
        shared: Arc<SharedAudioState>,
    ) -> Result<Stream, String> {
        let device = Self::pick_output_device(host, output_name)
            .ok_or_else(|| "Tidak ada speaker terdeteksi".to_string())?;
        let supported = device
            .default_output_config()
            .map_err(|e| format!("Config speaker gagal: {e}"))?;
        let out_rate = supported.sample_rate();
        let out_channels = supported.channels() as usize;
        let fmt = supported.sample_format();
        let config: cpal::StreamConfig = supported.into();

        let mix_mono = move |needed_out_frames: usize| -> Vec<f32> {
            let needed_24k =
                ((needed_out_frames as u64 * VOICE_SAMPLE_RATE as u64) / out_rate as u64).max(1)
                    as usize;
            let mut mixed_24k = vec![0.0f32; needed_24k];

            if !shared.deafened.load(Ordering::Relaxed) {
                if let Ok(mut queues) = shared.peer_queues.lock() {
                    for q in queues.values_mut() {
                        for out_s in &mut mixed_24k {
                            if let Some(s) = q.pop_front() {
                                *out_s += s;
                            } else {
                                break;
                            }
                        }
                    }
                }
                if let Ok(mut sb) = shared.soundboard_queue.lock() {
                    for out_s in &mut mixed_24k {
                        if let Some(s) = sb.pop_front() {
                            *out_s += s;
                        } else {
                            break;
                        }
                    }
                }
            }

            if shared.mic_test.load(Ordering::Relaxed)
                && let Ok(mut lb) = shared.loopback_queue.lock()
            {
                for out_s in &mut mixed_24k {
                    if let Some(s) = lb.pop_front() {
                        *out_s += s;
                    } else {
                        break;
                    }
                }
            }

            let mut out = resample_linear(&mixed_24k, VOICE_SAMPLE_RATE, out_rate);
            out.resize(needed_out_frames, 0.0);
            for s in &mut out {
                *s = s.clamp(-0.95, 0.95);
            }
            out
        };

        let err_fn = |_| {};
        let stream = match fmt {
            SampleFormat::F32 => device.build_output_stream(
                config,
                move |data: &mut [f32], _| {
                    let frames = data.len() / out_channels.max(1);
                    let mono = mix_mono(frames);
                    for (frame, sample) in data.chunks_mut(out_channels.max(1)).zip(mono.iter()) {
                        for ch in frame {
                            *ch = *sample;
                        }
                    }
                },
                err_fn,
                None,
            ),
            SampleFormat::I16 => device.build_output_stream(
                config,
                move |data: &mut [i16], _| {
                    let frames = data.len() / out_channels.max(1);
                    let mono = mix_mono(frames);
                    for (frame, sample) in data.chunks_mut(out_channels.max(1)).zip(mono.iter()) {
                        let v = (sample * 32767.0).clamp(-32768.0, 32767.0) as i16;
                        for ch in frame {
                            *ch = v;
                        }
                    }
                },
                err_fn,
                None,
            ),
            other => {
                return Err(format!("Format speaker {other:?} belum didukung"));
            }
        }
        .map_err(|e| format!("Stream speaker gagal: {e}"))?;

        stream
            .play()
            .map_err(|e| format!("Start speaker gagal: {e}"))?;
        Ok(stream)
    }
}
