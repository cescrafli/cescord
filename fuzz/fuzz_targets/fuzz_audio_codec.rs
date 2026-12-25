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
    let third = pcm.len() / 3;
    let two_third = (pcm.len() * 2) / 3;
    // Exercise skew -> unity recovery transitions for both arbitrary rates and 48k -> 48k / 24k fast paths.
    resampler.process_into_with_skew(&pcm[..third], src_rate, dst_rate, 1.001, &mut out);
    resampler.process_into_with_skew(&pcm[third..two_third], src_rate, dst_rate, 0.999, &mut out);
    resampler.process_into_with_skew(&pcm[two_third..], src_rate, dst_rate, 1.0, &mut out);

    let mut r48 = StreamingResampler::default();
    r48.process_into_with_skew(&pcm, 48_000, 48_000, 1.001, &mut out);
    r48.process_into_with_skew(&pcm, 48_000, 48_000, 1.0, &mut out);
    let mut r24 = StreamingResampler::default();
    r24.process_into_with_skew(&pcm, 48_000, 24_000, 0.999, &mut out);
    r24.process_into_with_skew(&pcm, 48_000, 24_000, 1.0, &mut out);

    // Push sequenced frames with intentional gap (seq 0 -> seq 3) and pull multiple underrun windows
    // while speech is active to fuzz Pitch-OLA PLC and recovery crossfades.
    let mut jb = AdaptiveJitterBuffer::default();
    jb.push_sequenced(1, 0, pcm.clone());
    jb.push_sequenced(1, 3, pcm.clone());
    jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
    jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
    jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
    jb.push_sequenced(1, 4, pcm);
    jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
    jb.mark_end_of_speech();
    jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
});
