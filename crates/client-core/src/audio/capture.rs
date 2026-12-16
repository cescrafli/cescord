//! Lock-free, allocation-free microphone capture stream pushing raw mono samples into an `SpscRing`,
//! paired with a background phase-continuous resample + VAD + ADPCM encode worker thread.

use crate::audio::codec::{
    AdpcmEncoder, StreamingResampler, VOICE_FRAME_SAMPLES, VOICE_SAMPLE_RATE,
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

pub fn open_capture_pipeline(
    host: &cpal::Host,
    input_name: Option<&str>,
    shared: Arc<SharedAudioState>,
    out_rate: u32,
    outgoing_tx: mpsc::Sender<VoicePayloadKind>,
) -> Result<(Stream, JoinHandle<()>), String> {
    let device = pick_input_device(host, input_name)
        .ok_or_else(|| "Tidak ada mikrofon terdeteksi".to_string())?;
    let supported = device
        .default_input_config()
        .map_err(|e| format!("Config mic gagal: {e}"))?;
    let in_rate = supported.sample_rate();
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
            return Err(format!("Format sampel mic {other:?} belum didukung"));
        }
    }
    .map_err(|e| format!("Stream mic gagal: {e}"))?;

    stream.play().map_err(|e| format!("Start mic gagal: {e}"))?;

    let worker = std::thread::Builder::new()
        .name("cescord-audio-cap".into())
        .spawn(move || capture_worker(shared, in_rate, out_rate, outgoing_tx))
        .map_err(|e| format!("Worker mic gagal: {e}"))?;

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
    let mut adpcm = AdpcmEncoder::default();
    let mut vad = VadDetector::default();
    let mut pcm_i16 = vec![0i16; VOICE_FRAME_SAMPLES];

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
            shared.local_speaking.store(false, Ordering::Relaxed);
            shared
                .local_level_bits
                .store(0.0f32.to_bits(), Ordering::Relaxed);
            pending_24k.clear();
            in_resampler.reset();
            lb_resampler.reset();
            vad.reset();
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
            pending_24k.push((s * gain).clamp(-1.0, 1.0));
        }

        while pending_24k.len() >= VOICE_FRAME_SAMPLES {
            let thresh = f32::from_bits(shared.vad_threshold_bits.load(Ordering::Relaxed));
            let active_ptt = !shared.push_to_talk.load(Ordering::Relaxed)
                || shared.ptt_pressed.load(Ordering::Relaxed);
            let (level, vad_open) = vad.process_frame(&pending_24k[..VOICE_FRAME_SAMPLES], thresh);
            let speaking = active_ptt && vad_open;

            shared
                .local_level_bits
                .store(level.to_bits(), Ordering::Relaxed);
            shared.local_speaking.store(speaking, Ordering::Relaxed);

            if testing {
                lb_resampler.process_into(
                    &pending_24k[..VOICE_FRAME_SAMPLES],
                    VOICE_SAMPLE_RATE,
                    out_rate,
                    &mut lb_buf,
                );
                shared.loopback_ring.push_slice(&lb_buf);
            } else if speaking {
                for (dst, &src) in pcm_i16
                    .iter_mut()
                    .zip(pending_24k[..VOICE_FRAME_SAMPLES].iter())
                {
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

            pending_24k.drain(..VOICE_FRAME_SAMPLES);
        }
    }
}
