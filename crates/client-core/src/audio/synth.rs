use crate::audio::codec::VOICE_SAMPLE_RATE;
use cescord_proto::SoundEffect;
use std::f32::consts::PI;

pub fn synthesize_effect(effect: SoundEffect) -> Vec<f32> {
    let sr = VOICE_SAMPLE_RATE as f32;
    match effect {
        SoundEffect::Kwek => {
            let len = (0.36 * sr) as usize;
            let mut out = Vec::with_capacity(len);
            let mut phase = 0.0f32;
            for i in 0..len {
                let t = i as f32 / sr;
                let burst1 = envelope(t, 0.0, 0.02, 0.07, 0.04);
                let burst2 = envelope(t, 0.16, 0.02, 0.09, 0.05);
                let env = burst1.max(burst2);
                let f = if t < 0.15 {
                    340.0 - 90.0 * (t / 0.15)
                } else {
                    360.0 - 110.0 * ((t - 0.15) / 0.21)
                };
                phase += 2.0 * PI * f / sr;
                let fundamental = phase.sin();
                let nasal = 0.6 * (phase * 2.5).sin() + 0.35 * (phase * 3.8).sin();
                out.push(((fundamental + nasal) * 0.22 * env).clamp(-0.8, 0.8));
            }
            out
        }
        SoundEffect::TerompetGagal => {
            let notes = [
                (293.66f32, 0.18f32),
                (277.18, 0.18),
                (261.63, 0.18),
                (246.94, 0.45),
            ];
            let mut out = Vec::new();
            let mut phase = 0.0f32;
            for (idx, (freq, dur)) in notes.iter().enumerate() {
                let n = (*dur * sr) as usize;
                for i in 0..n {
                    let t = i as f32 / sr;
                    let vibrato = if idx == 3 {
                        1.0 + 0.03 * (2.0 * PI * 6.0 * t).sin()
                    } else {
                        1.0
                    };
                    phase = (phase + (freq * vibrato) / sr).fract();
                    let env = envelope(t, 0.0, 0.015, dur - 0.05, 0.035);
                    let saw = (phase * 2.0) - 1.0;
                    out.push((saw * 0.22 * env).clamp(-0.8, 0.8));
                }
            }
            out
        }
        SoundEffect::Boing => {
            let len = (0.35 * sr) as usize;
            let mut out = Vec::with_capacity(len);
            let mut phase = 0.0f32;
            for i in 0..len {
                let t = i as f32 / sr;
                let freq =
                    220.0 + 380.0 * (1.0 - (-7.0 * t).exp()) + 30.0 * (2.0 * PI * 14.0 * t).sin();
                phase += 2.0 * PI * freq / sr;
                let env = (1.0 - t / 0.35).max(0.0);
                out.push((phase.sin() * 0.30 * env).clamp(-0.8, 0.8));
            }
            out
        }
        SoundEffect::LaserKuantum => {
            let len = (0.32 * sr) as usize;
            let mut out = Vec::with_capacity(len);
            let mut phase = 0.0f32;
            for i in 0..len {
                let t = i as f32 / sr;
                let freq = 1400.0 * (-8.5 * t).exp() + 180.0;
                phase += 2.0 * PI * freq / sr;
                let env = envelope(t, 0.0, 0.005, 0.22, 0.095);
                out.push(((phase.sin() + 0.3 * (2.0 * phase).sin()) * 0.25 * env).clamp(-0.8, 0.8));
            }
            out
        }
    }
}

fn envelope(t: f32, start: f32, attack: f32, hold: f32, release: f32) -> f32 {
    if t < start {
        return 0.0;
    }
    let dt = t - start;
    if dt < attack {
        dt / attack.max(1e-4)
    } else if dt < attack + hold {
        1.0
    } else if dt < attack + hold + release {
        1.0 - (dt - attack - hold) / release.max(1e-4)
    } else {
        0.0
    }
}
