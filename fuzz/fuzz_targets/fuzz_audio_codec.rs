#![no_main]

use cescord_client_core::audio::codec::{VOICE_SAMPLE_RATE, decode_adpcm_frame, resample_linear};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let pred = i16::from_le_bytes([data[0], data[1]]);
    let step_idx = data[2];
    let adpcm = &data[3..];
    let samples = decode_adpcm_frame(pred, step_idx, adpcm);
    assert_eq!(samples.len(), adpcm.len() * 2);
    assert!(samples.iter().all(|s| s.is_finite()));
    let resampled = resample_linear(&samples, VOICE_SAMPLE_RATE, 48_000);
    assert!(resampled.iter().all(|s| s.is_finite()));
});
