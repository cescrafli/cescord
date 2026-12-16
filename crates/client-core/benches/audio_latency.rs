use cescord_client_core::audio::codec::{
    AdpcmEncoder, StreamingResampler, VOICE_FRAME_SAMPLES, VOICE_SAMPLE_RATE, decode_adpcm_frame,
};
use cescord_client_core::audio::jitter::AdaptiveJitterBuffer;
use cescord_client_core::audio::ringbuf::SpscRing;
use cescord_client_core::audio::vad::VadDetector;
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let mut resampler = StreamingResampler::default();
    let mut resampled = Vec::with_capacity(VOICE_FRAME_SAMPLES + 16);
    let mut vad = VadDetector::default();
    let mut enc = AdpcmEncoder::default();
    let mut jitter = AdaptiveJitterBuffer::default();
    let ring = SpscRing::with_capacity(4800);

    let capture_48k: Vec<f32> = (0..960)
        .map(|i| (2.0 * std::f32::consts::PI * 440.0 * i as f32 / 48_000.0).sin() * 0.25)
        .collect();
    let mut i16_scratch = [0i16; VOICE_FRAME_SAMPLES];
    let mut pulled = Vec::with_capacity(VOICE_FRAME_SAMPLES);
    let mut ring_out = [0.0f32; VOICE_FRAME_SAMPLES];

    let warm = 20u64;
    for seq in 0..warm {
        resampler.process_into(&capture_48k, 48_000, VOICE_SAMPLE_RATE, &mut resampled);
        let (_, _) = vad.process_frame(&resampled, 0.01);
        for (dst, &s) in i16_scratch.iter_mut().zip(resampled.iter()) {
            *dst = (s.clamp(-1.0, 1.0) * 32767.0) as i16;
        }
        let (pred, idx, bytes) = enc.encode_frame(&i16_scratch);
        let dec = decode_adpcm_frame(pred, idx, &bytes);
        jitter.push_sequenced(1, seq, dec);
        jitter.pull_samples(VOICE_FRAME_SAMPLES, &mut pulled);
        let _ = ring.push_slice(&pulled);
        let _ = ring.pop_slice(&mut ring_out);
    }

    let iters = 2000u64;
    let start = Instant::now();
    for step in 0..iters {
        let seq = warm + step;
        resampler.process_into(&capture_48k, 48_000, VOICE_SAMPLE_RATE, &mut resampled);
        let (_, active) = vad.process_frame(&resampled, 0.01);
        for (dst, &s) in i16_scratch.iter_mut().zip(resampled.iter()) {
            *dst = (s.clamp(-1.0, 1.0) * 32767.0) as i16;
        }
        let (pred, idx, bytes) = enc.encode_frame(&i16_scratch);
        let dec = decode_adpcm_frame(pred, idx, &bytes);
        jitter.push_sequenced(1, seq, dec);
        jitter.pull_samples(VOICE_FRAME_SAMPLES, &mut pulled);
        let _ = ring.push_slice(&pulled);
        let read = ring.pop_slice(&mut ring_out);
        black_box((active, read, ring_out[0]));
    }
    let elapsed = start.elapsed();
    let per_frame_us = elapsed.as_secs_f64() * 1_000_000.0 / iters as f64;
    println!(
        "[bench/audio] 20ms_frame_pipeline (48k->24k+VAD+ADPCM+Jitter+SPSC) {per_frame_us:7.2} us/frame ({iters} frames)"
    );
}
