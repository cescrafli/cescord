//! Lock-free, allocation-free microphone capture stream pushing raw mono samples into an `SpscRing`,
//! paired with a background phase-continuous resample + VAD + ADPCM encode worker thread.

use crate::audio::codec::{
    AdpcmEncoder, BiquadHpf, StreamingResampler, VOICE_FRAME_SAMPLES, VOICE_SAMPLE_RATE,
    apply_raised_cosine_fade, rms_f32, soft_limit_sample,
};
use crate::audio::device::pick_input_device;
use crate::audio::vad::VadDetector;
use crate::audio::{SharedAudioState, record_stream_error};
use cescord_proto::VoicePayloadKind;
use cpal::traits::{DeviceTrait, StreamTrait};
use cpal::{SampleFormat, Stream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Default)]
struct TxFrameProcessor {
    vad: VadDetector,
    ptt_hangover: u8,
    was_speaking: bool,
}

impl TxFrameProcessor {
    fn reset(&mut self) {
        self.vad.reset();
        self.ptt_hangover = 0;
        self.was_speaking = false;
    }

    /// Evaluates one 20 ms 24 kHz frame with PTT VAD bypass + 200 ms tail + 10 ms fade ramps + `EndOfSpeech`.
    fn process_tx_frame(
        &mut self,
        frame_24k: &mut [f32; VOICE_FRAME_SAMPLES],
        thresh: f32,
        ptt_mode: bool,
        ptt_held: bool,
    ) -> (f32, bool, bool, bool) {
        let (level, active_now) = if ptt_mode {
            let lvl = rms_f32(frame_24k);
            if ptt_held {
                self.ptt_hangover = 10;
                (lvl, true)
            } else if self.ptt_hangover > 0 {
                self.ptt_hangover -= 1;
                (lvl, true)
            } else {
                (lvl, false)
            }
        } else {
            self.ptt_hangover = 0;
            self.vad.process_frame(frame_24k, thresh)
        };

        let mut emit_audio = false;
        let mut emit_eos = false;
        if active_now {
            if !self.was_speaking {
                apply_raised_cosine_fade(frame_24k, true);
            }
            emit_audio = true;
            self.was_speaking = true;
        } else if self.was_speaking {
            apply_raised_cosine_fade(frame_24k, false);
            emit_audio = true;
            emit_eos = true;
            self.was_speaking = false;
        }
        (level, active_now, emit_audio, emit_eos)
    }
}

pub fn open_capture_pipeline(
    host: &cpal::Host,
    input_name: Option<&str>,
    shared: Arc<SharedAudioState>,
    out_rate: u32,
    outgoing_tx: mpsc::Sender<VoicePayloadKind>,
) -> Result<(Stream, JoinHandle<()>), String> {
    let device =
        pick_input_device(host, input_name).ok_or_else(|| "No microphone detected".to_string())?;
    let supported = device
        .default_input_config()
        .map_err(|e| format!("Microphone config failed: {e}"))?;
    let in_rate = supported.sample_rate();
    if !crate::audio::codec::is_valid_audio_rate(in_rate) {
        return Err(format!(
            "Unsupported sample rate {in_rate} Hz (supported: 8-96 kHz; set Windows audio format to 48 kHz)."
        ));
    }
    let channels = (supported.channels() as usize).max(1);
    let fmt = supported.sample_format();
    let config: cpal::StreamConfig = supported.into();

    let cb_shared = Arc::clone(&shared);
    let err_flag = Arc::clone(&shared);
    let err_fn = move |err| {
        record_stream_error(&err_flag, "Capture", &err_flag.capture_error, err);
    };
    let stream = match fmt {
        SampleFormat::F32 => {
            let sh = Arc::clone(&cb_shared);
            device.build_input_stream(
                config,
                move |data: &[f32], _| {
                    for frame in data.chunks(channels) {
                        let sum: f32 = frame.iter().copied().sum();
                        let _ = sh.mic_raw_ring.push_one(sum / frame.len() as f32);
                    }
                },
                err_fn,
                None,
            )
        }
        SampleFormat::I16 => {
            let sh = Arc::clone(&cb_shared);
            device.build_input_stream(
                config,
                move |data: &[i16], _| {
                    for frame in data.chunks(channels) {
                        let sum: f32 = frame.iter().map(|&s| s as f32 / 32768.0).sum();
                        let _ = sh.mic_raw_ring.push_one(sum / frame.len() as f32);
                    }
                },
                err_fn,
                None,
            )
        }
        SampleFormat::U16 => {
            let sh = Arc::clone(&cb_shared);
            device.build_input_stream(
                config,
                move |data: &[u16], _| {
                    for frame in data.chunks(channels) {
                        let sum: f32 = frame.iter().map(|&s| (s as f32 - 32768.0) / 32768.0).sum();
                        let _ = sh.mic_raw_ring.push_one(sum / frame.len() as f32);
                    }
                },
                err_fn,
                None,
            )
        }
        SampleFormat::I32 => {
            let sh = Arc::clone(&cb_shared);
            device.build_input_stream(
                config,
                move |data: &[i32], _| {
                    for frame in data.chunks(channels) {
                        let sum: f32 = frame.iter().map(|&s| s as f32 / 2_147_483_648.0).sum();
                        let _ = sh.mic_raw_ring.push_one(sum / frame.len() as f32);
                    }
                },
                err_fn,
                None,
            )
        }
        other => {
            return Err(format!("Unsupported microphone sample format: {other:?}"));
        }
    }
    .map_err(|e| format!("Microphone stream failed: {e}"))?;

    stream
        .play()
        .map_err(|e| format!("Microphone start failed: {e}"))?;

    let worker = std::thread::Builder::new()
        .name("cescord-audio-cap".into())
        .spawn(move || capture_worker(shared, in_rate, out_rate, outgoing_tx))
        .map_err(|e| format!("Microphone worker failed: {e}"))?;

    Ok((stream, worker))
}

fn capture_worker(
    shared: Arc<SharedAudioState>,
    in_rate: u32,
    out_rate: u32,
    outgoing_tx: mpsc::Sender<VoicePayloadKind>,
) {
    let mut raw_chunk = vec![0.0f32; ((in_rate as usize / 50).max(128)) * 4];
    let mut resampled_buf = Vec::<f32>::with_capacity(VOICE_FRAME_SAMPLES * 2);
    let mut lb_buf = Vec::<f32>::with_capacity((out_rate as usize / 50).max(256) * 2);
    let mut pending_24k = Vec::<f32>::with_capacity(VOICE_FRAME_SAMPLES * 2);
    let mut in_resampler = StreamingResampler::default();
    let mut lb_resampler = StreamingResampler::default();
    let mut hpf = BiquadHpf::new_85hz(VOICE_SAMPLE_RATE);
    let mut adpcm = AdpcmEncoder::default();
    let mut tx_proc = TxFrameProcessor::default();
    let mut frame_24k = [0.0f32; VOICE_FRAME_SAMPLES];
    let mut pcm_i16 = [0i16; VOICE_FRAME_SAMPLES];

    while !shared.shutdown.load(Ordering::Acquire) {
        let n = shared.mic_raw_ring.pop_slice(&mut raw_chunk);
        if n == 0 {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }

        let testing = shared.mic_test.load(Ordering::Relaxed);
        if (shared.muted.load(Ordering::Relaxed) || shared.deafened.load(Ordering::Relaxed))
            && !testing
        {
            if tx_proc.was_speaking {
                // Apply a 5 ms raised-cosine fade-out on the tail frame to avoid muting clicks.
                const MUTE_FADE: usize = VOICE_FRAME_SAMPLES / 4;
                if pending_24k.len() >= MUTE_FADE {
                    let mut tail = [0.0f32; VOICE_FRAME_SAMPLES];
                    tail[..MUTE_FADE].copy_from_slice(&pending_24k[..MUTE_FADE]);
                    for (i, s) in tail[..MUTE_FADE].iter_mut().enumerate() {
                        let w = 0.5
                            * (1.0 + (std::f32::consts::PI * i as f32 / MUTE_FADE as f32).cos());
                        *s *= w;
                    }
                    for (dst, &src) in pcm_i16.iter_mut().zip(tail.iter()) {
                        *dst = (src * 32767.0).clamp(-32768.0, 32767.0) as i16;
                    }
                    let (pred_sample, step_index, data) = adpcm.encode_frame(&pcm_i16);
                    let _ = outgoing_tx.try_send(VoicePayloadKind::AdpcmFrame {
                        sample_rate: VOICE_SAMPLE_RATE,
                        pred_sample,
                        step_index,
                        data,
                    });
                }
                let _ = outgoing_tx.try_send(VoicePayloadKind::EndOfSpeech);
            }
            shared.local_speaking.store(false, Ordering::Relaxed);
            shared
                .local_level_bits
                .store(0.0f32.to_bits(), Ordering::Relaxed);
            pending_24k.clear();
            in_resampler.reset();
            lb_resampler.reset();
            hpf.reset();
            tx_proc.reset();
            continue;
        }

        let gain = f32::from_bits(shared.mic_gain_bits.load(Ordering::Relaxed));
        in_resampler.process_into(
            &raw_chunk[..n],
            in_rate,
            VOICE_SAMPLE_RATE,
            &mut resampled_buf,
        );
        for &s in &resampled_buf {
            let hp = hpf.process_sample(s);
            pending_24k.push(soft_limit_sample(hp * gain));
        }

        while pending_24k.len() >= VOICE_FRAME_SAMPLES {
            frame_24k.copy_from_slice(&pending_24k[..VOICE_FRAME_SAMPLES]);
            let thresh = f32::from_bits(shared.vad_threshold_bits.load(Ordering::Relaxed));
            let ptt_mode = shared.push_to_talk.load(Ordering::Relaxed);
            let ptt_held = shared.ptt_pressed.load(Ordering::Relaxed);

            if testing {
                let (level, _) = tx_proc.vad.process_frame(&frame_24k, thresh);
                shared
                    .local_level_bits
                    .store(level.to_bits(), Ordering::Relaxed);
                shared.local_speaking.store(true, Ordering::Relaxed);
                lb_resampler.process_into(&frame_24k, VOICE_SAMPLE_RATE, out_rate, &mut lb_buf);
                shared.loopback_ring.push_slice(&lb_buf);
            } else {
                let (level, active_now, emit_audio, emit_eos) =
                    tx_proc.process_tx_frame(&mut frame_24k, thresh, ptt_mode, ptt_held);
                shared
                    .local_level_bits
                    .store(level.to_bits(), Ordering::Relaxed);
                shared.local_speaking.store(active_now, Ordering::Relaxed);
                if emit_audio {
                    for (dst, &src) in pcm_i16.iter_mut().zip(frame_24k.iter()) {
                        *dst = (src * 32767.0).clamp(-32768.0, 32767.0) as i16;
                    }
                    let (pred_sample, step_index, data) = adpcm.encode_frame(&pcm_i16);
                    let _ = outgoing_tx.try_send(VoicePayloadKind::AdpcmFrame {
                        sample_rate: VOICE_SAMPLE_RATE,
                        pred_sample,
                        step_index,
                        data,
                    });
                }
                if emit_eos {
                    let _ = outgoing_tx.try_send(VoicePayloadKind::EndOfSpeech);
                }
            }

            pending_24k.drain(..VOICE_FRAME_SAMPLES);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptt_bypasses_vad_and_emits_hangover_tail_plus_end_of_speech() {
        let mut proc = TxFrameProcessor::default();
        let mut whisper = [0.0005f32; VOICE_FRAME_SAMPLES];
        // Even well below thresh (0.08), PTT held transmits immediately with fade-in ramp.
        let (_, active, emit, eos) = proc.process_tx_frame(&mut whisper, 0.08, true, true);
        assert!(active && emit && !eos);
        assert!(whisper[0].abs() < 1e-6);

        // Released -> holds open for 10 frames (200 ms tail) then emits fade-out + EndOfSpeech.
        for _ in 0..10 {
            let mut f = [0.0005f32; VOICE_FRAME_SAMPLES];
            let (_, act, em, e) = proc.process_tx_frame(&mut f, 0.08, true, false);
            assert!(act && em && !e);
        }
        let mut end_frame = [0.2f32; VOICE_FRAME_SAMPLES];
        let (_, act, em, eos) = proc.process_tx_frame(&mut end_frame, 0.08, true, false);
        assert!(!act && em && eos);
        assert_eq!(end_frame[VOICE_FRAME_SAMPLES - 1], 0.0);
    }
}
