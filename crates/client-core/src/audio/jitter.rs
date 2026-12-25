//! Per-peer sequence-ordered adaptive audio jitter buffer with 70-400 Hz Pitch-OLA PLC and clock-drift hint.

use crate::audio::codec::VOICE_FRAME_SAMPLES;
use std::collections::{BTreeMap, VecDeque};
use std::f32::consts::PI;

const MIN_PREFILL_SAMPLES: usize = VOICE_FRAME_SAMPLES * 2; // 40 ms
const MAX_PREFILL_SAMPLES: usize = VOICE_FRAME_SAMPLES * 6; // 120 ms
const HARD_CAP_SAMPLES: usize = VOICE_FRAME_SAMPLES * 12; // 240 ms
const MAX_REORDER_FRAMES: usize = 12;

const PITCH_HISTORY_MAX: usize = 960; // 40 ms @ 24 kHz
const PITCH_MIN_LAG: usize = 60; // 400 Hz @ 24 kHz
const PITCH_MAX_LAG: usize = 342; // 70 Hz @ 24 kHz
const PLC_CROSSFADE_SAMPLES: usize = 72; // 3 ms @ 24 kHz
const MAX_PLC_SAMPLES: usize = 2400; // 100 ms @ 24 kHz

pub struct AdaptiveJitterBuffer {
    instance_id: Option<u64>,
    next_expected_seq: Option<u64>,
    reorder_queue: BTreeMap<u64, Vec<f32>>,
    samples: VecDeque<f32>,
    history: VecDeque<f32>,
    target_prefill: usize,
    primed: bool,
    eos_received: bool,
    last_sample: f32,
    underrun_streak: u32,
    steady_pulls: u32,
    stalled_underruns: u8,
    plc_active: bool,
    plc_period_buf: Vec<f32>,
    plc_period_pos: usize,
    plc_samples_emitted: usize,
    plc_last_atten: f32,
    recover_fade_rem: usize,
}

impl Default for AdaptiveJitterBuffer {
    fn default() -> Self {
        Self {
            instance_id: None,
            next_expected_seq: None,
            reorder_queue: BTreeMap::new(),
            samples: VecDeque::with_capacity(HARD_CAP_SAMPLES),
            history: VecDeque::with_capacity(PITCH_HISTORY_MAX),
            target_prefill: MIN_PREFILL_SAMPLES,
            primed: false,
            eos_received: false,
            last_sample: 0.0,
            underrun_streak: 0,
            steady_pulls: 0,
            stalled_underruns: 0,
            plc_active: false,
            plc_period_buf: Vec::with_capacity(PITCH_MAX_LAG),
            plc_period_pos: 0,
            plc_samples_emitted: 0,
            plc_last_atten: 0.0,
            recover_fade_rem: 0,
        }
    }
}

impl AdaptiveJitterBuffer {
    pub fn mark_end_of_speech(&mut self) {
        self.eos_received = true;
    }

    /// Returns a +/-0.1% clock-drift ratio hint based on jitter queue fill relative to `target_prefill`.
    pub fn suggested_skew(&self) -> f64 {
        if self.samples.len() > self.target_prefill + VOICE_FRAME_SAMPLES * 2 {
            1.001
        } else if self.primed
            && !self.eos_received
            && self.samples.len() < self.target_prefill.saturating_sub(VOICE_FRAME_SAMPLES / 2)
        {
            0.999
        } else {
            1.0
        }
    }

    /// Queues a decoded voice frame sorted by `(sender_instance_id, seq)`, reordering out-of-order
    /// UDP packets and resetting cleanly if the peer restarted its voice session.
    pub fn push_sequenced(&mut self, sender_instance_id: u64, seq: u64, incoming: Vec<f32>) {
        if self.instance_id != Some(sender_instance_id) {
            self.instance_id = Some(sender_instance_id);
            self.next_expected_seq = Some(seq);
            self.reorder_queue.clear();
            self.samples.clear();
            self.history.clear();
            self.primed = false;
            self.eos_received = false;
            self.underrun_streak = 0;
            self.plc_active = false;
            self.plc_samples_emitted = 0;
            self.plc_last_atten = 0.0;
            self.recover_fade_rem = 0;
        }

        let Some(expected) = self.next_expected_seq else {
            return;
        };
        if seq < expected {
            return;
        }
        self.reorder_queue.entry(seq).or_insert(incoming);

        while self.reorder_queue.len() > MAX_REORDER_FRAMES {
            if let Some((oldest_seq, frame)) = self.reorder_queue.pop_first() {
                self.next_expected_seq = Some(oldest_seq + 1);
                self.push_decoded(&frame);
            }
        }
        self.stalled_underruns = 0;

        self.drain_in_order();
    }

    fn drain_in_order(&mut self) {
        while let Some(expected) = self.next_expected_seq {
            if let Some(frame) = self.reorder_queue.remove(&expected) {
                self.push_decoded(&frame);
                self.next_expected_seq = Some(expected + 1);
            } else {
                break;
            }
        }
    }

    pub fn push_decoded(&mut self, incoming: &[f32]) {
        self.eos_received = false;
        self.samples.extend(incoming);
        while self.samples.len() > HARD_CAP_SAMPLES {
            self.samples.pop_front();
        }
        if !self.primed && self.samples.len() >= self.target_prefill {
            self.primed = true;
        }
    }

    fn push_history(&mut self, sample: f32) {
        if self.history.len() >= PITCH_HISTORY_MAX {
            self.history.pop_front();
        }
        self.history.push_back(sample);
    }

    fn estimate_pitch_period(&self) -> Option<usize> {
        let h_len = self.history.len();
        if h_len < PITCH_MAX_LAG + 120 {
            return None;
        }
        let win = 160usize.min(h_len - PITCH_MAX_LAG);
        let tail_start = h_len - win;
        let mut mean_tail = 0.0f32;
        for i in 0..win {
            mean_tail += self.history[tail_start + i];
        }
        mean_tail /= win as f32;

        let mut e_tail = 0.0f32;
        for i in 0..win {
            let s = self.history[tail_start + i] - mean_tail;
            e_tail += s * s;
        }
        // Reject DC-only or silent windows as unvoiced so PLC decays rapidly without holding DC offsets.
        if e_tail < 1e-4 {
            return None;
        }

        let eval_lag = |lag: usize| -> f32 {
            let base = tail_start - lag;
            let mut mean_ref = 0.0f32;
            for i in 0..win {
                mean_ref += self.history[base + i];
            }
            mean_ref /= win as f32;

            let mut dot = 0.0f32;
            let mut e_ref = 0.0f32;
            for i in 0..win {
                let a = self.history[tail_start + i] - mean_tail;
                let b = self.history[base + i] - mean_ref;
                dot += a * b;
                e_ref += b * b;
            }
            let denom = (e_tail * e_ref).sqrt();
            if denom > 1e-6 { dot / denom } else { -1.0 }
        };

        let mut best_lag = PITCH_MIN_LAG;
        let mut best_corr = -1.0f32;
        for lag in (PITCH_MIN_LAG..=PITCH_MAX_LAG).step_by(2) {
            let corr = eval_lag(lag);
            if corr > best_corr {
                best_corr = corr;
                best_lag = lag;
            }
        }
        let lo = best_lag.saturating_sub(1).max(PITCH_MIN_LAG);
        let hi = (best_lag + 1).min(PITCH_MAX_LAG);
        for lag in lo..=hi {
            let corr = eval_lag(lag);
            if corr > best_corr {
                best_corr = corr;
                best_lag = lag;
            }
        }
        if best_corr >= 0.45 {
            Some(best_lag)
        } else {
            None
        }
    }

    fn build_plc_period(&mut self) {
        self.plc_period_buf.clear();
        self.plc_period_pos = 0;
        let Some(lag) = self.estimate_pitch_period() else {
            return;
        };
        let h_len = self.history.len();
        let start = h_len - lag;
        for i in 0..lag {
            self.plc_period_buf.push(self.history[start + i]);
        }
        // 3 ms (72-sample) Hann overlap-add blend at period seam so periodic playback stays click-free.
        let ov = PLC_CROSSFADE_SAMPLES.min(lag / 3);
        if ov > 0 && h_len >= lag + ov {
            let pre_start = h_len - lag - ov;
            for i in 0..ov {
                let w_up = 0.5 * (1.0 - (PI * i as f32 / ov as f32).cos());
                let head_s = self.plc_period_buf[i];
                let prev_s = self.history[pre_start + i];
                self.plc_period_buf[i] = prev_s * (1.0 - w_up) + head_s * w_up;
            }
        }
    }

    #[inline]
    fn next_plc_sample(&mut self) -> f32 {
        if self.plc_samples_emitted >= MAX_PLC_SAMPLES {
            self.last_sample *= 0.94;
            return if self.last_sample.abs() < 1e-5 {
                0.0
            } else {
                self.last_sample
            };
        }
        let atten = {
            let progress = self.plc_samples_emitted as f32 / MAX_PLC_SAMPLES as f32;
            (1.0 - progress).powi(2) * (-progress * 2.5).exp()
        };
        self.plc_last_atten = atten;
        self.plc_samples_emitted += 1;
        let s = if !self.plc_period_buf.is_empty() {
            let base = self.plc_period_buf[self.plc_period_pos];
            self.plc_period_pos += 1;
            if self.plc_period_pos >= self.plc_period_buf.len() {
                self.plc_period_pos = 0;
            }
            base * atten
        } else {
            self.last_sample * 0.94
        };
        self.last_sample = s;
        s
    }

    /// Pulls `count` 24 kHz samples for mixing, advancing stalled reorder gaps with 70-400 Hz OLA PLC.
    pub fn pull_samples(&mut self, count: usize, out: &mut Vec<f32>) {
        out.clear();
        out.reserve(count);

        if self.samples.len() < count && !self.reorder_queue.is_empty() {
            self.stalled_underruns = self.stalled_underruns.saturating_add(1);
            if let Some(&first_queued) = self.reorder_queue.keys().next()
                && (self.reorder_queue.len() >= 2 || self.stalled_underruns >= 2)
            {
                self.next_expected_seq = Some(first_queued);
                self.stalled_underruns = 0;
                self.drain_in_order();
                if !self.samples.is_empty() {
                    self.primed = true;
                }
            }
        } else {
            self.stalled_underruns = 0;
        }

        if !self.primed {
            out.resize(count, 0.0);
            return;
        }

        if self.samples.len() >= count {
            if self.plc_active {
                self.plc_active = false;
                self.recover_fade_rem = PLC_CROSSFADE_SAMPLES;
            }
            self.plc_samples_emitted = 0;
            for _ in 0..count {
                let real_s = self.samples.pop_front().unwrap_or(0.0);
                let mixed = if self.recover_fade_rem > 0 {
                    let done = PLC_CROSSFADE_SAMPLES - self.recover_fade_rem;
                    let w_real =
                        0.5 * (1.0 - (PI * done as f32 / PLC_CROSSFADE_SAMPLES as f32).cos());
                    let plc_s = if !self.plc_period_buf.is_empty() {
                        let v =
                            self.plc_period_buf[self.plc_period_pos % self.plc_period_buf.len()];
                        self.plc_period_pos += 1;
                        v * self.plc_last_atten
                    } else {
                        self.last_sample * 0.94
                    };
                    self.recover_fade_rem -= 1;
                    plc_s * (1.0 - w_real) + real_s * w_real
                } else {
                    real_s
                };
                self.last_sample = mixed;
                self.push_history(real_s);
                out.push(mixed);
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

        while let Some(s) = self.samples.pop_front() {
            self.last_sample = s;
            self.push_history(s);
            out.push(s);
        }
        if self.eos_received {
            while out.len() < count {
                self.last_sample *= 0.9;
                out.push(self.last_sample);
            }
            self.plc_active = false;
            self.plc_samples_emitted = 0;
            return;
        }

        if !self.plc_active {
            self.plc_active = true;
            self.plc_samples_emitted = 0;
            self.build_plc_period();
        }
        while out.len() < count {
            let s = self.next_plc_sample();
            out.push(s);
        }

        self.underrun_streak += 1;
        self.steady_pulls = 0;
        if self.underrun_streak >= 2 {
            self.target_prefill =
                (self.target_prefill + VOICE_FRAME_SAMPLES).min(MAX_PREFILL_SAMPLES);
            if self.plc_samples_emitted >= MAX_PLC_SAMPLES {
                self.primed = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_buffer_reorders_out_of_order_packets_and_fades_on_underrun() {
        let mut jb = AdaptiveJitterBuffer::default();
        let f0 = vec![0.2f32; VOICE_FRAME_SAMPLES];
        let f1 = vec![0.4f32; VOICE_FRAME_SAMPLES];
        let f2 = vec![0.6f32; VOICE_FRAME_SAMPLES];
        let mut out = Vec::new();

        // Packet 0 arrives -> in reorder window, waiting for prefill (2 frames).
        jb.push_sequenced(11, 0, f0);
        jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        assert!(out.iter().all(|&s| s == 0.0));

        // Packet 2 arrives BEFORE packet 1 -> held until packet 1 fills the gap.
        jb.push_sequenced(11, 2, f2);
        assert_eq!(jb.reorder_queue.len(), 1);
        jb.push_sequenced(11, 1, f1);
        assert!(jb.reorder_queue.is_empty());

        jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        assert!((out[0] - 0.2).abs() < 1e-6);
        jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        assert!((out[0] - 0.4).abs() < 1e-6);
        jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        assert!((out[0] - 0.6).abs() < 1e-6);

        // Two consecutive underruns decay smoothly and raise adaptive prefill target.
        jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        assert!(out[0].abs() <= 0.6 && out[VOICE_FRAME_SAMPLES - 1].abs() < 0.05);
        jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        assert!(jb.target_prefill > MIN_PREFILL_SAMPLES);

        // Single tail packet behind a permanently dropped gap flushes within 2 stalled pulls.
        let f_tail = vec![0.75f32; VOICE_FRAME_SAMPLES];
        jb.primed = true;
        jb.push_sequenced(11, 50, f_tail);
        assert_eq!(jb.reorder_queue.len(), 1);
        jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        assert!(
            out[0].abs() < 0.05 && (out[out.len() - 1] - 0.75).abs() < 1e-6,
            "Recovery crossfade must ramp smoothly to recovered packet level"
        );
        assert!(jb.reorder_queue.is_empty());
    }

    #[test]
    fn pitch_ola_plc_synthesizes_periodic_concealment_and_attenuates_to_zero_by_100ms() {
        let mut jb = AdaptiveJitterBuffer::default();
        // Feed 3 frames (60 ms) of a clean 200 Hz voiced sine wave (period = 120 samples @ 24 kHz).
        let mut out = Vec::new();
        for seq in 0u64..3 {
            let mut frame = Vec::with_capacity(VOICE_FRAME_SAMPLES);
            for i in 0..VOICE_FRAME_SAMPLES {
                let sample_idx = (seq as usize) * VOICE_FRAME_SAMPLES + i;
                frame.push((2.0 * PI * 200.0 * sample_idx as f32 / 24_000.0).sin() * 0.5);
            }
            jb.push_sequenced(77, seq, frame);
        }
        // Pull all 3 frames so history buffer populates.
        for _ in 0..3 {
            jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        }
        // Lost packet: first 20 ms PLC must synthesize non-trivial voiced energy matching pitch period.
        jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        let energy_first = out.iter().map(|s| s * s).sum::<f32>() / out.len() as f32;
        assert!(
            energy_first > 0.02,
            "Pitch-OLA PLC must carry voiced energy on initial loss frame: {energy_first}"
        );
        // Pull out past 100 ms -> attenuation reaches ~0.0 smoothly.
        for _ in 0..5 {
            jb.pull_samples(VOICE_FRAME_SAMPLES, &mut out);
        }
        let end_rms = (out.iter().map(|s| s * s).sum::<f32>() / out.len() as f32).sqrt();
        assert!(
            end_rms < 1e-4,
            "PLC must attenuate near zero by 100 ms: {end_rms}"
        );
    }
}
