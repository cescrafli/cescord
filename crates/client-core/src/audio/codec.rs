//! Pure-Rust IMA-ADPCM 4:1 audio codec and linear resampler.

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
    let mut predictor = init_pred as i32;
    let mut step_index = (init_idx as i32).clamp(0, 88);
    let mut out = Vec::with_capacity(bytes.len() * 2);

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

    for &b in bytes {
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

pub fn resample_linear(input: &[f32], src_rate: u32, dst_rate: u32) -> Vec<f32> {
    if input.is_empty() || src_rate == 0 || dst_rate == 0 {
        return Vec::new();
    }
    if src_rate == dst_rate {
        return input.to_vec();
    }
    let out_len = ((input.len() as u64 * dst_rate as u64) / src_rate as u64).max(1) as usize;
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
    fn adpcm_roundtrip_and_deterministic_malformed_corpus_never_panic() {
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

        // Arbitrary extreme predictors / out-of-range step indices / resampler rates never panic or produce NaN.
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            seed
        };
        for _ in 0..2000 {
            let pred = (next() >> 48) as i16;
            let idx = (next() & 0xFF) as u8; // intentionally includes > 88
            let len = ((next() >> 16) as usize) % 300;
            let bytes: Vec<u8> = (0..len).map(|_| (next() & 0xFF) as u8).collect();
            let out = decode_adpcm_frame(pred, idx, &bytes);
            assert_eq!(out.len(), len * 2);
            assert!(
                out.iter()
                    .all(|s| s.is_finite() && (-1.1..=1.1).contains(s))
            );
        }
    }
}
