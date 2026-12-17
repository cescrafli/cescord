#![cfg_attr(not(windows), no_main)]

use cescord_client_core::audio::codec::{
    BiquadHpf, StreamingResampler, VOICE_FRAME_SAMPLES, VOICE_SAMPLE_RATE, decode_adpcm_frame,
    resample_linear, soft_limit_sample,
};
use cescord_client_core::audio::jitter::AdaptiveJitterBuffer;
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

    let mut pcm = decode_adpcm_frame(init_pred, init_idx, payload);
    let mut hpf = BiquadHpf::new_85hz(VOICE_SAMPLE_RATE);
    hpf.process_in_place(&mut pcm);
    for s in &mut pcm {
        *s = soft_limit_sample(*s);
    }
    let _ = resample_linear(&pcm, src_rate, dst_rate);
    let _ = resample_linear(&pcm, src_rate, VOICE_SAMPLE_RATE);

    let mut resampler = StreamingResampler::default();
    let mut out = Vec::new();
    let mid = pcm.len() / 2;
    resampler.process_into_with_skew(&pcm[..mid], src_rate, dst_rate, 1.001, &mut out);
    resampler.process_into_with_skew(&pcm[mid..], src_rate, dst_rate, 0.999, &mut out);

    let mut jb = AdaptiveJitterBuffer::default();
    jb.push_sequenced(1, 0, pcm.clone());
    jb.mark_end_of_speech();
    jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
});
