//! Voice Activity Detector with Schmitt hysteresis, adaptive noise-floor tracking, and hangover smoothing.

use crate::audio::codec::rms_f32;

const HANGOVER_FRAMES: u8 = 12; // ~240 ms at 20 ms frame cadence

#[derive(Default)]
pub struct VadDetector {
    hangover_left: u8,
    is_open: bool,
    noise_floor: f32,
}

impl VadDetector {
    pub fn reset(&mut self) {
        self.hangover_left = 0;
        self.is_open = false;
        self.noise_floor = 0.0;
    }

    /// Evaluates one frame against `max(threshold, adaptive_noise_floor * 2.2)` with 0.65x close hysteresis.
    pub fn process_frame(&mut self, frame: &[f32], threshold: f32) -> (f32, bool) {
        let level = rms_f32(frame);
        let open_gate = threshold.max(self.noise_floor * 2.2);
        let close_gate = open_gate * 0.65;
        let above_gate = if self.is_open {
            level >= close_gate
        } else {
            level >= open_gate
        };
        if above_gate {
            self.is_open = true;
            self.hangover_left = HANGOVER_FRAMES;
            (level, true)
        } else {
            if self.hangover_left > 0 {
                self.hangover_left -= 1;
                (level, true)
            } else {
                self.is_open = false;
                // Track stationary background hum slowly only while gate is closed.
                self.noise_floor = if self.noise_floor == 0.0 {
                    level * 0.5
                } else {
                    (self.noise_floor * 0.96 + level * 0.04).min(0.08)
                };
                (level, false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vad_holds_open_across_brief_pauses_then_closes() {
        let mut vad = VadDetector::default();
        let loud = [0.25f32; 480];
        let quiet = [0.001f32; 480];

        let (_, active) = vad.process_frame(&loud, 0.02);
        assert!(active);

        for _ in 0..HANGOVER_FRAMES {
            let (_, hold) = vad.process_frame(&quiet, 0.02);
            assert!(hold, "hangover must keep gate open briefly");
        }
        let (_, closed) = vad.process_frame(&quiet, 0.02);
        assert!(!closed, "gate must close after hangover expires");
    }

    #[test]
    fn vad_hysteresis_holds_quiet_syllable_above_close_gate() {
        let mut vad = VadDetector::default();
        let trigger = [0.05f32; 480];
        let dip = [0.015f32; 480]; // 0.015 >= 0.02 * 0.65 (0.013) -> stays open indefinitely!
        assert!(vad.process_frame(&trigger, 0.02).1);
        for _ in 0..(HANGOVER_FRAMES * 2) {
            assert!(vad.process_frame(&dip, 0.02).1);
        }
    }
}
