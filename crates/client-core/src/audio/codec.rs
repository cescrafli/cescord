//! Pure-Rust IMA-ADPCM 4:1 audio codec and phase-continuous stateful linear resampler.

use cescord_proto::{MAX_ADPCM_FRAME_BYTES, MAX_AUDIO_SAMPLE_RATE, MIN_AUDIO_SAMPLE_RATE};

const INDEX_TABLE: [i8; 16] = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];

const STEP_TABLE: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

pub const VOICE_SAMPLE_RATE: u32 = 24_000;
pub const VOICE_FRAME_SAMPLES: usize = 480; // 20 ms at 24 kHz -> 240 bytes ADPCM

pub fn is_valid_audio_rate(rate: u32) -> bool {
    (MIN_AUDIO_SAMPLE_RATE..=MAX_AUDIO_SAMPLE_RATE).contains(&rate)
}

#[derive(Default)]
pub struct AdpcmEncoder {
    predictor: i32,
    step_index: i32,
}

impl AdpcmEncoder {
    pub fn encode_frame(&mut self, samples: &[i16]) -> (i16, u8, Vec<u8>) {
        if samples.is_empty() {
            return (self.predictor as i16, self.step_index as u8, Vec::new());
        }
        let init_pred = self.predictor.clamp(-32768, 32767) as i16;
        let init_idx = self.step_index.clamp(0, 88) as u8;

        let mut out = Vec::with_capacity(samples.len().div_ceil(2));
        let mut low_nibble = 0u8;
        let mut have_low = false;

        for &sample in samples {
            let nibble = self.encode_sample(sample);
            if !have_low {
                low_nibble = nibble;
                have_low = true;
            } else {
                out.push(low_nibble | (nibble << 4));
                have_low = false;
            }
        }
        if have_low {
            out.push(low_nibble);
        }
        (init_pred, init_idx, out)
    }

    fn encode_sample(&mut self, sample: i16) -> u8 {
        let step = STEP_TABLE[self.step_index as usize];
        let mut diff = sample as i32 - self.predictor;
        let mut nibble = 0u8;
        if diff < 0 {
            nibble = 8;
            diff = -diff;
        }
        let mut vpdiff = step >> 3;
        if diff >= step {
            nibble |= 4;
            diff -= step;
            vpdiff += step;
        }
        if diff >= (step >> 1) {
            nibble |= 2;
            diff -= step >> 1;
            vpdiff += step >> 1;
        }
        if diff >= (step >> 2) {
            nibble |= 1;
            vpdiff += step >> 2;
        }

        if (nibble & 8) != 0 {
            self.predictor -= vpdiff;
        } else {
            self.predictor += vpdiff;
        }
        self.predictor = self.predictor.clamp(-32768, 32767);
        self.step_index = (self.step_index + INDEX_TABLE[nibble as usize] as i32).clamp(0, 88);
        nibble
    }
}

pub fn decode_adpcm_frame(init_pred: i16, init_idx: u8, bytes: &[u8]) -> Vec<f32> {
    let bounded = &bytes[..bytes.len().min(MAX_ADPCM_FRAME_BYTES)];
    let mut predictor = init_pred as i32;
    let mut step_index = (init_idx as i32).clamp(0, 88);
    let mut out = Vec::with_capacity(bounded.len() * 2);

    let mut step_decode = |nibble: u8| {
        let step = STEP_TABLE[step_index as usize];
        let mut vpdiff = step >> 3;
        if (nibble & 4) != 0 {
            vpdiff += step;
        }
        if (nibble & 2) != 0 {
            vpdiff += step >> 1;
        }
        if (nibble & 1) != 0 {
            vpdiff += step >> 2;
        }
        if (nibble & 8) != 0 {
            predictor -= vpdiff;
        } else {
            predictor += vpdiff;
        }
        predictor = predictor.clamp(-32768, 32767);
        step_index = (step_index + INDEX_TABLE[nibble as usize] as i32).clamp(0, 88);
        predictor as f32 / 32768.0
    };

    for &b in bounded {
        out.push(step_decode(b & 0x0F));
        out.push(step_decode((b >> 4) & 0x0F));
    }
    out
}

pub fn rms_f32(samples: &[f32]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    let sum: f32 = samples.iter().map(|s| s * s).sum();
    (sum / samples.len() as f32).sqrt().clamp(0.0, 1.0)
}

/// Phase-continuous resampler carrying boundary sample & fractional phase across 10–20 ms chunks
/// so upsampling/downsampling never introduces click discontinuities between audio callbacks.
#[derive(Default)]
pub struct StreamingResampler {
    pos: f64,
    prev_tail: f32,
    lp_state: f32,
    filtered_scratch: Vec<f32>,
}

impl StreamingResampler {
    pub fn reset(&mut self) {
        self.pos = 0.0;
        self.prev_tail = 0.0;
        self.lp_state = 0.0;
        self.filtered_scratch.clear();
    }

    pub fn process_into(
        &mut self,
        input: &[f32],
        src_rate: u32,
        dst_rate: u32,
        out: &mut Vec<f32>,
    ) {
        out.clear();
        if input.is_empty() || !is_valid_audio_rate(src_rate) || !is_valid_audio_rate(dst_rate) {
            return;
        }
        if src_rate == dst_rate {
            out.extend_from_slice(input);
            if let Some(&last) = input.last() {
                self.prev_tail = last;
            }
            return;
        }

        let ratio = src_rate as f64 / dst_rate as f64;
        // Single-pole anti-aliasing pre-filter when downsampling aggressively.
        let alpha = if dst_rate < src_rate {
            (dst_rate as f32 / src_rate as f32).clamp(0.15, 1.0)
        } else {
            1.0
        };

        let est_len = ((input.len() as f64 / ratio).ceil() as usize).saturating_add(4);
        out.reserve(est_len);

        let len_f = input.len() as f64;
        let sample_at = |signed_idx: isize, lp_filtered: &[f32]| -> f32 {
            if signed_idx < 0 {
                self.prev_tail
            } else {
                lp_filtered[(signed_idx as usize).min(lp_filtered.len() - 1)]
            }
        };

        // Light pre-filter only when downsampling; zero-alloc scratch buffer reuse across callbacks.
        if alpha < 0.999 {
            self.filtered_scratch.clear();
            self.filtered_scratch.reserve(input.len());
            for &s in input {
                self.lp_state += alpha * (s - self.lp_state);
                self.filtered_scratch.push(self.lp_state);
            }
            while self.pos < len_f {
                let idx = self.pos.floor() as isize;
                let frac = (self.pos - idx as f64) as f32;
                let s0 = if idx - 1 < 0 {
                    self.prev_tail
                } else {
                    self.filtered_scratch[((idx - 1) as usize).min(self.filtered_scratch.len() - 1)]
                };
                let s1 = if idx < 0 {
                    self.prev_tail
                } else {
                    self.filtered_scratch[(idx as usize).min(self.filtered_scratch.len() - 1)]
                };
                out.push(s0 * (1.0 - frac) + s1 * frac);
                self.pos += ratio;
            }
            self.prev_tail = *self.filtered_scratch.last().unwrap_or(&self.prev_tail);
        } else {
            while self.pos < len_f {
                let idx = self.pos.floor() as isize;
                let frac = (self.pos - idx as f64) as f32;
                let s0 = sample_at(idx - 1, input);
                let s1 = sample_at(idx, input);
                out.push(s0 * (1.0 - frac) + s1 * frac);
                self.pos += ratio;
            }
            self.prev_tail = *input.last().unwrap_or(&self.prev_tail);
        }
        self.pos -= len_f;
        if self.pos < 0.0 {
            self.pos = 0.0;
        }
    }
}

/// Bounded stateless linear resampler safely validating `MIN_AUDIO_SAMPLE_RATE..=MAX_AUDIO_SAMPLE_RATE`
/// to prevent remote OOM crashes via crafted sample rates.
pub fn resample_linear(input: &[f32], src_rate: u32, dst_rate: u32) -> Vec<f32> {
    if input.is_empty() || !is_valid_audio_rate(src_rate) || !is_valid_audio_rate(dst_rate) {
        return Vec::new();
    }
    if src_rate == dst_rate {
        return input.to_vec();
    }
    let out_len = ((input.len() as u64 * dst_rate as u64) / src_rate as u64)
        .clamp(1, (MAX_AUDIO_SAMPLE_RATE as u64) * 2) as usize;
    let ratio = src_rate as f64 / dst_rate as f64;
    let mut out = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let pos = i as f64 * ratio;
        let idx = (pos as usize).min(input.len() - 1);
        let next = (idx + 1).min(input.len() - 1);
        let frac = (pos - idx as f64) as f32;
        out.push(input[idx] * (1.0 - frac) + input[next] * frac);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adpcm_roundtrip_and_invalid_sample_rate_oom_guard() {
        let mut enc = AdpcmEncoder::default();
        let mut input_i16 = Vec::with_capacity(VOICE_FRAME_SAMPLES * 4);
        for i in 0..(VOICE_FRAME_SAMPLES * 4) {
            let t = i as f32 / VOICE_SAMPLE_RATE as f32;
            let s = (2.0 * std::f32::consts::PI * 440.0 * t).sin() * 14000.0;
            input_i16.push(s as i16);
        }

        let mut decoded = Vec::new();
        for chunk in input_i16.chunks(VOICE_FRAME_SAMPLES) {
            let (pred, idx, bytes) = enc.encode_frame(chunk);
            assert!(bytes.len() <= 240);
            decoded.extend(decode_adpcm_frame(pred, idx, &bytes));
        }

        let mut signal_energy = 0.0f64;
        let mut err_energy = 0.0f64;
        for (orig, rec) in input_i16.iter().zip(decoded.iter()) {
            let o = *orig as f64 / 32768.0;
            let r = *rec as f64;
            signal_energy += o * o;
            err_energy += (o - r) * (o - r);
        }
        let snr_db = 10.0 * (signal_energy / err_energy.max(1e-12)).log10();
        assert!(snr_db > 20.0, "ADPCM SNR too low: {snr_db:.2} dB");

        // Adversarial OOM guard: `sample_rate = 1` or `u32::MAX` MUST safely produce empty output instead of 96 MB allocation.
        let tiny_pcm = [0.5f32; 480];
        assert!(resample_linear(&tiny_pcm, 1, VOICE_SAMPLE_RATE).is_empty());
        assert!(resample_linear(&tiny_pcm, u32::MAX, VOICE_SAMPLE_RATE).is_empty());

        let mut resampler = StreamingResampler::default();
        let mut out = Vec::new();
        resampler.process_into(&tiny_pcm, 1, VOICE_SAMPLE_RATE, &mut out);
        assert!(out.is_empty());

        // Continuous phase test: 48 kHz -> 24 kHz sine wave stays smooth across chunk boundary.
        let mut sine_48k = Vec::with_capacity(960);
        for i in 0..960 {
            sine_48k.push((2.0 * std::f32::consts::PI * 300.0 * i as f32 / 48_000.0).sin());
        }
        let mut p1 = Vec::new();
        let mut p2 = Vec::new();
        resampler.process_into(&sine_48k[..480], 48_000, 24_000, &mut p1);
        resampler.process_into(&sine_48k[480..], 48_000, 24_000, &mut p2);
        let jump = (p2[0] - *p1.last().unwrap()).abs();
        assert!(jump < 0.15, "resampler seam click detected: jump={jump}");
    }
}
