//! Pure-Rust IMA-ADPCM 4:1 audio codec, 85 Hz Butterworth HPF, soft limiter,
//! and Blackman-Harris windowed-sinc + cubic Hermite streaming resampler.

use cescord_proto::{MAX_ADPCM_FRAME_BYTES, MAX_AUDIO_SAMPLE_RATE, MIN_AUDIO_SAMPLE_RATE};
use std::f32::consts::PI;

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

/// Soft knee limiter preventing harsh digital clipping above +/-0.85 without dynamic-range pumping.
#[inline]
pub fn soft_limit_sample(x: f32) -> f32 {
    let abs = x.abs();
    if abs <= 0.85 {
        x
    } else {
        x.signum() * (0.85 + 0.15 * ((abs - 0.85) / 0.15).tanh())
    }
}

/// Applies a 10 ms raised-cosine fade-in or fade-out envelope (240 samples at 24 kHz) in place.
pub fn apply_raised_cosine_fade(frame: &mut [f32], fade_in: bool) {
    let ramp = (VOICE_FRAME_SAMPLES / 2).min(frame.len());
    if ramp == 0 {
        return;
    }
    for (i, sample) in frame[..ramp].iter_mut().enumerate() {
        let phase = PI * (i as f32) / (ramp as f32);
        let w = if fade_in {
            0.5 * (1.0 - phase.cos())
        } else {
            0.5 * (1.0 + phase.cos())
        };
        *sample *= w;
    }
    if !fade_in && frame.len() > ramp {
        frame[ramp..].fill(0.0);
    }
}

/// 2nd-order Butterworth 85 Hz high-pass biquad (Direct Form II Transposed) eliminating rumble and DC drift.
#[derive(Clone, Debug)]
pub struct BiquadHpf {
    b0: f32,
    b1: f32,
    b2: f32,
    a1: f32,
    a2: f32,
    z1: f32,
    z2: f32,
}

impl BiquadHpf {
    pub fn new_85hz(sample_rate: u32) -> Self {
        let fs = (sample_rate.max(8_000)) as f32;
        let w0 = 2.0 * PI * 85.0 / fs;
        let cos_w0 = w0.cos();
        let sin_w0 = w0.sin();
        let alpha = sin_w0 / std::f32::consts::SQRT_2;
        let a0 = 1.0 + alpha;
        Self {
            b0: ((1.0 + cos_w0) * 0.5) / a0,
            b1: -(1.0 + cos_w0) / a0,
            b2: ((1.0 + cos_w0) * 0.5) / a0,
            a1: (-2.0 * cos_w0) / a0,
            a2: (1.0 - alpha) / a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    pub fn reset(&mut self) {
        self.z1 = 0.0;
        self.z2 = 0.0;
    }

    #[inline]
    pub fn process_sample(&mut self, x: f32) -> f32 {
        let y = self.b0 * x + self.z1;
        self.z1 = self.b1 * x - self.a1 * y + self.z2;
        self.z2 = self.b2 * x - self.a2 * y;
        y
    }

    pub fn process_in_place(&mut self, samples: &mut [f32]) {
        for s in samples {
            *s = self.process_sample(*s);
        }
    }
}

fn design_blackman_harris_lpf<const N: usize>(cutoff_norm: f32) -> [f32; N] {
    let mut taps = [0.0f32; N];
    let center = (N - 1) as f32 * 0.5;
    let m = (N - 1) as f32;
    let wc = 2.0 * PI * cutoff_norm.clamp(0.01, 0.48);
    let mut sum = 0.0f32;
    for (n, tap) in taps.iter_mut().enumerate() {
        let k = n as f32 - center;
        let sinc = if k.abs() < 1e-6 {
            wc / PI
        } else {
            (wc * k).sin() / (PI * k)
        };
        let t = 2.0 * PI * (n as f32) / m;
        let win =
            0.35875 - 0.48829 * t.cos() + 0.14128 * (2.0 * t).cos() - 0.01168 * (3.0 * t).cos();
        *tap = sinc * win;
        sum += *tap;
    }
    if sum.abs() > 1e-9 {
        for tap in &mut taps {
            *tap /= sum;
        }
    }
    taps
}

/// Phase-continuous windowed-sinc (31-tap Blackman-Harris + 15-tap anti-imaging post-filter)
/// paired with 4-point cubic Hermite interpolation supporting +/-0.1% clock-drift skew.
pub struct StreamingResampler {
    pos: f64,
    down_hist: [f32; 31],
    hermite_prev: [f32; 3],
    hermite_lookahead: [f32; 2],
    lookahead_len: usize,
    post_hist: [f32; 15],
    cached_src: u32,
    cached_dst: u32,
    taps_down: [f32; 31],
    taps_post: [f32; 15],
    filtered_scratch: Vec<f32>,
    combined_scratch: Vec<f32>,
    hermite_scratch: Vec<f32>,
}

impl Default for StreamingResampler {
    fn default() -> Self {
        Self {
            pos: 0.0,
            down_hist: [0.0; 31],
            hermite_prev: [0.0; 3],
            hermite_lookahead: [0.0; 2],
            lookahead_len: 0,
            post_hist: [0.0; 15],
            cached_src: 0,
            cached_dst: 0,
            taps_down: [0.0; 31],
            taps_post: [0.0; 15],
            filtered_scratch: Vec::new(),
            combined_scratch: Vec::new(),
            hermite_scratch: Vec::new(),
        }
    }
}

impl StreamingResampler {
    pub fn reset(&mut self) {
        self.pos = 0.0;
        self.down_hist = [0.0; 31];
        self.hermite_prev = [0.0; 3];
        self.hermite_lookahead = [0.0; 2];
        self.lookahead_len = 0;
        self.post_hist = [0.0; 15];
        self.filtered_scratch.clear();
        self.combined_scratch.clear();
        self.hermite_scratch.clear();
    }

    fn ensure_taps(&mut self, src_rate: u32, dst_rate: u32) {
        if self.cached_src == src_rate && self.cached_dst == dst_rate {
            return;
        }
        self.cached_src = src_rate;
        self.cached_dst = dst_rate;
        if dst_rate < src_rate {
            let cutoff_hz = (dst_rate as f32 * 0.43).min(10_200.0);
            self.taps_down = design_blackman_harris_lpf::<31>(cutoff_hz / src_rate as f32);
        } else if dst_rate > src_rate {
            let cutoff_hz = (src_rate as f32 * 0.45).min(10_800.0);
            self.taps_post = design_blackman_harris_lpf::<15>(cutoff_hz / dst_rate as f32);
        }
    }

    #[inline]
    fn cubic_hermite(y0: f32, y1: f32, y2: f32, y3: f32, t: f32) -> f32 {
        let a = -0.5 * y0 + 1.5 * y1 - 1.5 * y2 + 0.5 * y3;
        let b = y0 - 2.5 * y1 + 2.0 * y2 - 0.5 * y3;
        let c = -0.5 * y0 + 0.5 * y2;
        ((a * t + b) * t + c) * t + y1
    }

    fn run_cubic_hermite_into(&mut self, src: &[f32], ratio: f64, dst: &mut Vec<f32>) {
        dst.clear();
        // Prepend the 2-sample carry-over lookahead so `idx + 1` and `idx + 2` never clamp at chunk edges.
        let mut combined = std::mem::take(&mut self.combined_scratch);
        combined.clear();
        combined.extend_from_slice(&self.hermite_lookahead[..self.lookahead_len]);
        combined.extend_from_slice(src);
        let total = combined.len();
        if total <= 2 {
            self.lookahead_len = total;
            self.hermite_lookahead[..total].copy_from_slice(&combined[..total]);
            self.combined_scratch = combined;
            return;
        }
        let consumable = total - 2;
        let consumable_f = consumable as f64;
        let sample_at = |idx: isize| -> f32 {
            if idx < 0 {
                let p = (3 + idx).clamp(0, 2) as usize;
                self.hermite_prev[p]
            } else {
                combined[idx as usize]
            }
        };
        while self.pos < consumable_f {
            let idx = self.pos.floor() as isize;
            let frac = (self.pos - idx as f64) as f32;
            let y0 = sample_at(idx - 1);
            let y1 = sample_at(idx);
            let y2 = sample_at(idx + 1);
            let y3 = sample_at(idx + 2);
            dst.push(Self::cubic_hermite(y0, y1, y2, y3, frac));
            self.pos += ratio;
        }
        self.pos = (self.pos - consumable_f).max(0.0);
        if consumable >= 3 {
            self.hermite_prev
                .copy_from_slice(&combined[consumable - 3..consumable]);
        } else {
            for &s in &combined[..consumable] {
                self.hermite_prev[0] = self.hermite_prev[1];
                self.hermite_prev[1] = self.hermite_prev[2];
                self.hermite_prev[2] = s;
            }
        }
        self.hermite_lookahead[0] = combined[consumable];
        self.hermite_lookahead[1] = combined[consumable + 1];
        self.lookahead_len = 2;
        self.combined_scratch = combined;
    }

    pub fn process_into(
        &mut self,
        input: &[f32],
        src_rate: u32,
        dst_rate: u32,
        out: &mut Vec<f32>,
    ) {
        self.process_into_with_skew(input, src_rate, dst_rate, 1.0, out);
    }

    pub fn process_into_with_skew(
        &mut self,
        input: &[f32],
        src_rate: u32,
        dst_rate: u32,
        skew: f64,
        out: &mut Vec<f32>,
    ) {
        out.clear();
        if input.is_empty() || !is_valid_audio_rate(src_rate) || !is_valid_audio_rate(dst_rate) {
            return;
        }
        let clamped_skew = skew.clamp(0.999, 1.001);
        let near_unity_skew = (clamped_skew - 1.0).abs() < 1e-6;
        // Drain any buffered lookahead before taking fast paths so skew recovery never drops samples.
        if self.lookahead_len == 0 && src_rate == dst_rate && near_unity_skew {
            out.extend_from_slice(input);
            if input.len() >= 3 {
                self.hermite_prev.copy_from_slice(&input[input.len() - 3..]);
            }
            return;
        }

        self.ensure_taps(src_rate, dst_rate);

        // Zero-alloc symmetric 31-tap Blackman-Harris half-band FIR fast path for 48 kHz -> 24 kHz.
        if self.lookahead_len == 0 && src_rate == 48_000 && dst_rate == 24_000 && near_unity_skew {
            let est = input.len() / 2 + 2;
            out.reserve(est);
            let mut phase = (self.pos.round() as usize) & 1;
            let taps = self.taps_down;
            for &s in input {
                self.down_hist.copy_within(1..31, 0);
                self.down_hist[30] = s;
                if phase == 0 {
                    let mut acc = self.down_hist[15] * taps[15];
                    for k in 0..15 {
                        acc += (self.down_hist[k] + self.down_hist[30 - k]) * taps[k];
                    }
                    out.push(acc);
                    phase = 1;
                } else {
                    phase = 0;
                }
            }
            self.pos = phase as f64;
            return;
        }

        let ratio = (src_rate as f64 / dst_rate as f64) * clamped_skew;
        let est_len = ((input.len() as f64 / ratio).ceil() as usize).saturating_add(4);
        out.reserve(est_len);

        if dst_rate < src_rate {
            self.filtered_scratch.clear();
            self.filtered_scratch.reserve(input.len());
            let taps = self.taps_down;
            for &s in input {
                self.down_hist.copy_within(1..31, 0);
                self.down_hist[30] = s;
                let mut acc = self.down_hist[15] * taps[15];
                for k in 0..15 {
                    acc += (self.down_hist[k] + self.down_hist[30 - k]) * taps[k];
                }
                self.filtered_scratch.push(acc);
            }
            let src_len = self.filtered_scratch.len();
            let src = std::mem::take(&mut self.filtered_scratch);
            self.run_cubic_hermite_into(&src[..src_len], ratio, out);
            self.filtered_scratch = src;
        } else if dst_rate > src_rate {
            let mut herm = std::mem::take(&mut self.hermite_scratch);
            self.run_cubic_hermite_into(input, ratio, &mut herm);
            let taps = self.taps_post;
            for &s in &herm {
                self.post_hist.copy_within(1..15, 0);
                self.post_hist[14] = s;
                let mut acc = self.post_hist[7] * taps[7];
                for k in 0..7 {
                    acc += (self.post_hist[k] + self.post_hist[14 - k]) * taps[k];
                }
                out.push(acc);
            }
            self.hermite_scratch = herm;
        } else {
            self.run_cubic_hermite_into(input, ratio, out);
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

        // 15 kHz out-of-band alias tone at 48 kHz -> 24 kHz must be attenuated by > 45 dB.
        resampler.reset();
        let mut high_tone = Vec::with_capacity(4800);
        for i in 0..4800 {
            high_tone.push((2.0 * std::f32::consts::PI * 15_000.0 * i as f32 / 48_000.0).sin());
        }
        let mut high_out = Vec::new();
        resampler.process_into(&high_tone, 48_000, 24_000, &mut high_out);
        let steady_rms = rms_f32(&high_out[64..]).max(1e-7);
        let atten_db = 20.0 * (0.70710677f32 / steady_rms).log10();
        assert!(
            atten_db > 45.0,
            "15 kHz FIR stopband attenuation too weak: {atten_db:.2} dB"
        );
    }
}
