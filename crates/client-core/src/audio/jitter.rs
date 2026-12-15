//! Per-peer adaptive audio jitter buffer with bounded delay and soft PLC fade on underflow.

use crate::audio::codec::VOICE_FRAME_SAMPLES;
use std::collections::VecDeque;

const MIN_PREFILL_SAMPLES: usize = VOICE_FRAME_SAMPLES * 2; // 40 ms
const MAX_PREFILL_SAMPLES: usize = VOICE_FRAME_SAMPLES * 6; // 120 ms
const HARD_CAP_SAMPLES: usize = VOICE_FRAME_SAMPLES * 12; // 240 ms

pub struct AdaptiveJitterBuffer {
    samples: VecDeque<f32>,
    target_prefill: usize,
    primed: bool,
    last_sample: f32,
    underrun_streak: u32,
    steady_pulls: u32,
}

impl Default for AdaptiveJitterBuffer {
    fn default() -> Self {
        Self {
            samples: VecDeque::with_capacity(HARD_CAP_SAMPLES),
            target_prefill: MIN_PREFILL_SAMPLES,
            primed: false,
            last_sample: 0.0,
            underrun_streak: 0,
            steady_pulls: 0,
        }
    }
}

impl AdaptiveJitterBuffer {
    pub fn push_decoded(&mut self, incoming: &[f32]) {
        self.samples.extend(incoming);
        while self.samples.len() > HARD_CAP_SAMPLES {
            self.samples.pop_front();
        }
        if !self.primed && self.samples.len() >= self.target_prefill {
            self.primed = true;
        }
    }

    /// Pulls `count` 24 kHz samples for mixing, absorbing jitter before playout and
    /// decaying gracefully via packet-loss concealment if network delivery stalls.
    pub fn pull_samples(&mut self, count: usize, out: &mut Vec<f32>) {
        out.clear();
        out.reserve(count);

        if !self.primed {
            out.resize(count, 0.0);
            return;
        }

        if self.samples.len() >= count {
            for _ in 0..count {
                let s = self.samples.pop_front().unwrap_or(0.0);
                self.last_sample = s;
                out.push(s);
            }
            self.steady_pulls += 1;
            self.underrun_streak = 0;
            if self.steady_pulls > 150 && self.target_prefill > MIN_PREFILL_SAMPLES {
                self.target_prefill =
                    (self.target_prefill - VOICE_FRAME_SAMPLES / 2).max(MIN_PREFILL_SAMPLES);
                self.steady_pulls = 0;
            }
            return;
        }

        // Partial drain + exponential decay PLC fade-out on underrun.
        while let Some(s) = self.samples.pop_front() {
            self.last_sample = s;
            out.push(s);
        }
        while out.len() < count {
            self.last_sample *= 0.94;
            out.push(self.last_sample);
        }

        self.underrun_streak += 1;
        self.steady_pulls = 0;
        if self.underrun_streak >= 2 {
            self.target_prefill =
                (self.target_prefill + VOICE_FRAME_SAMPLES).min(MAX_PREFILL_SAMPLES);
            self.primed = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_buffer_absorbs_bursts_and_fades_on_underrun() {
        let mut jb = AdaptiveJitterBuffer::default();
        let frame = vec![0.4f32; VOICE_FRAME_SAMPLES];
        let mut out = Vec::new();

        // Below initial prefill -> silenced until primed.
        jb.push_decoded(&frame);
        jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        assert!(out.iter().all(|&s| s == 0.0));

        // Reaches prefill (2 frames) -> outputs smoothly.
        jb.push_decoded(&frame);
        jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        assert!((out[0] - 0.4).abs() < 1e-6);

        // Drain second buffered frame cleanly, then induce two consecutive underruns.
        jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        assert!((out[0] - 0.4).abs() < 1e-6);

        jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        assert!(out[0].abs() <= 0.4 && out[VOICE_FRAME_SAMPLES - 1].abs() < 0.05);
        jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        assert!(jb.target_prefill > MIN_PREFILL_SAMPLES);
    }
}
