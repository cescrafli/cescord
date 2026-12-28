//! Real-time, strictly lock-free and allocation-free `cpal` speaker playback stream.

use crate::audio::codec::{VOICE_SAMPLE_RATE, soft_limit_sample};
use crate::audio::device::pick_output_device;
use crate::audio::{SharedAudioState, record_stream_error};
use cpal::traits::{DeviceTrait, StreamTrait};
use cpal::{SampleFormat, Stream};
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub fn open_playback_stream(
    host: &cpal::Host,
    output_name: Option<&str>,
    shared: Arc<SharedAudioState>,
) -> Result<(Stream, u32), String> {
    let device =
        pick_output_device(host, output_name).ok_or_else(|| "No speaker detected".to_string())?;
    let supported = device
        .default_output_config()
        .map_err(|e| format!("Speaker config failed: {e}"))?;
    let out_rate = supported.sample_rate().max(VOICE_SAMPLE_RATE.min(8000));
    if !crate::audio::codec::is_valid_audio_rate(out_rate) {
        return Err(format!(
            "Unsupported sample rate {out_rate} Hz (supported: 8-96 kHz; set Windows audio format to 48 kHz)."
        ));
    }
    let out_channels = (supported.channels() as usize).max(1);
    let fmt = supported.sample_format();
    let config: cpal::StreamConfig = supported.into();

    let err_flag = Arc::clone(&shared);
    let err_fn = move |err| {
        record_stream_error(&err_flag, "Playback", &err_flag.playback_error, err);
    };
    let stream = match fmt {
        SampleFormat::F32 => {
            let sh = Arc::clone(&shared);
            device.build_output_stream(
                config,
                move |data: &mut [f32], _| {
                    for frame in data.chunks_mut(out_channels) {
                        let sample = mix_one_sample(&sh);
                        for ch in frame {
                            *ch = sample;
                        }
                    }
                },
                err_fn,
                None,
            )
        }
        SampleFormat::I16 => {
            let sh = Arc::clone(&shared);
            device.build_output_stream(
                config,
                move |data: &mut [i16], _| {
                    for frame in data.chunks_mut(out_channels) {
                        let v = (mix_one_sample(&sh) * 32767.0).clamp(-32768.0, 32767.0) as i16;
                        for ch in frame {
                            *ch = v;
                        }
                    }
                },
                err_fn,
                None,
            )
        }
        SampleFormat::U16 => {
            let sh = Arc::clone(&shared);
            device.build_output_stream(
                config,
                move |data: &mut [u16], _| {
                    for frame in data.chunks_mut(out_channels) {
                        let v =
                            ((mix_one_sample(&sh) * 32767.0) + 32768.0).clamp(0.0, 65535.0) as u16;
                        for ch in frame {
                            *ch = v;
                        }
                    }
                },
                err_fn,
                None,
            )
        }
        SampleFormat::I32 => {
            let sh = Arc::clone(&shared);
            device.build_output_stream(
                config,
                move |data: &mut [i32], _| {
                    for frame in data.chunks_mut(out_channels) {
                        let v = (mix_one_sample(&sh) as f64 * 2_147_483_647.0)
                            .clamp(-2_147_483_648.0, 2_147_483_647.0)
                            as i32;
                        for ch in frame {
                            *ch = v;
                        }
                    }
                },
                err_fn,
                None,
            )
        }
        other => {
            return Err(format!("Unsupported speaker sample format: {other:?}"));
        }
    }
    .map_err(|e| format!("Speaker stream failed: {e}"))?;

    stream
        .play()
        .map_err(|e| format!("Speaker start failed: {e}"))?;
    Ok((stream, out_rate))
}

/// Strictly allocation-free and lock-free single-frame soft-limited mixer inside OS audio callback.
#[inline]
fn mix_one_sample(shared: &SharedAudioState) -> f32 {
    let mut acc = 0.0f32;
    if !shared.deafened.load(Ordering::Relaxed) {
        for slot in &shared.peer_slots {
            if slot.user_id.load(Ordering::Relaxed) != 0
                && let Some(s) = slot.ring.pop_one()
            {
                acc += s;
            }
        }
        if let Some(s) = shared.remote_sb_ring.pop_one() {
            acc += s;
        }
        if let Some(s) = shared.local_sb_ring.pop_one() {
            acc += s;
        }
    }
    if shared.mic_test.load(Ordering::Relaxed)
        && let Some(s) = shared.loopback_ring.pop_one()
    {
        acc += s;
    }
    soft_limit_sample(acc)
}
