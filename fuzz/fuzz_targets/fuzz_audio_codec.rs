#![cfg_attr(not(windows), no_main)]

use cescord_client_core::audio::codec::{
    StreamingResampler, VOICE_SAMPLE_RATE, decode_adpcm_frame, resample_linear,
};
use cescord_fuzz::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 11 {
        return;
    }
    let init_pred = i16::from_le_bytes([data[0], data[1]]);
    let init_idx = data[2];
    let src_rate = u32::from_le_bytes([data[3], data[4], data[5], data[6]]);
    let dst_rate = u32::from_le_bytes([data[7], data[8], data[9], data[10]]);
    let payload = &data[11..];

    let pcm = decode_adpcm_frame(init_pred, init_idx, payload);
    let _ = resample_linear(&pcm, src_rate, dst_rate);
    let _ = resample_linear(&pcm, src_rate, VOICE_SAMPLE_RATE);

    let mut resampler = StreamingResampler::default();
    let mut out = Vec::new();
    let mid = pcm.len() / 2;
    resampler.process_into(&pcm[..mid], src_rate, dst_rate, &mut out);
    resampler.process_into(&pcm[mid..], src_rate, dst_rate, &mut out);
});
