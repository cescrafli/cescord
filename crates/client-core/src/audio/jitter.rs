//! Per-peer sequence-ordered adaptive audio jitter buffer with PLC fade on gaps/underflow.

use crate::audio::codec::VOICE_FRAME_SAMPLES;
use std::collections::{BTreeMap, VecDeque};

const MIN_PREFILL_SAMPLES: usize = VOICE_FRAME_SAMPLES * 2; // 40 ms
const MAX_PREFILL_SAMPLES: usize = VOICE_FRAME_SAMPLES * 6; // 120 ms
const HARD_CAP_SAMPLES: usize = VOICE_FRAME_SAMPLES * 12; // 240 ms
const MAX_REORDER_FRAMES: usize = 12;

pub struct AdaptiveJitterBuffer {
    instance_id: Option<u64>,
    next_expected_seq: Option<u64>,
    reorder_queue: BTreeMap<u64, Vec<f32>>,
    samples: VecDeque<f32>,
    target_prefill: usize,
    primed: bool,
    last_sample: f32,
    underrun_streak: u32,
    steady_pulls: u32,
    stalled_underruns: u8,
}

impl Default for AdaptiveJitterBuffer {
    fn default() -> Self {
        Self {
            instance_id: None,
            next_expected_seq: None,
            reorder_queue: BTreeMap::new(),
            samples: VecDeque::with_capacity(HARD_CAP_SAMPLES),
            target_prefill: MIN_PREFILL_SAMPLES,
            primed: false,
            last_sample: 0.0,
            underrun_streak: 0,
            steady_pulls: 0,
            stalled_underruns: 0,
        }
    }
}

impl AdaptiveJitterBuffer {
    /// Queues a decoded voice frame sorted by `(sender_instance_id, seq)`, reordering out-of-order
    /// UDP packets and resetting cleanly if the peer restarted its voice session.
    pub fn push_sequenced(&mut self, sender_instance_id: u64, seq: u64, incoming: Vec<f32>) {
        if self.instance_id != Some(sender_instance_id) {
            self.instance_id = Some(sender_instance_id);
            self.next_expected_seq = Some(seq);
            self.reorder_queue.clear();
            self.samples.clear();
            self.primed = false;
            self.underrun_streak = 0;
        }

        let Some(expected) = self.next_expected_seq else {
            return;
        };
        if seq < expected {
            // Late/duplicate frame behind current playout pointer: drop cleanly.
            return;
        }
        self.reorder_queue.entry(seq).or_insert(incoming);

        // If queue holds more than MAX_REORDER_FRAMES due to a permanently lost earlier packet, advance window.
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
        self.samples.extend(incoming);
        while self.samples.len() > HARD_CAP_SAMPLES {
            self.samples.pop_front();
        }
        if !self.primed && self.samples.len() >= self.target_prefill {
            self.primed = true;
        }
    }

    /// Pulls `count` 24 kHz samples for mixing, advancing stalled reorder gaps with smooth PLC if needed.
    pub fn pull_samples(&mut self, count: usize, out: &mut Vec<f32>) {
        out.clear();
        out.reserve(count);

        if self.samples.len() < count && !self.reorder_queue.is_empty() {
            // Advance stalled reorder gaps cleanly even when only 1 final tail packet waits behind a dropped seq.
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
        assert!((out[0] - 0.75).abs() < 1e-6);
        assert!(jb.reorder_queue.is_empty());
    }
}
