//! Lock-free, allocation-free, safe single-producer single-consumer (SPSC) audio ring buffer.
//! Backed by a fixed `Box<[AtomicU32]>` storing `f32::to_bits()`, eliminating `Mutex` contention
//! and heap allocations inside real-time `cpal` audio hardware callbacks.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

pub struct SpscRing {
    buf: Box<[AtomicU32]>,
    capacity: usize,
    head: AtomicUsize,
    tail: AtomicUsize,
    clear_requested: AtomicBool,
}

impl SpscRing {
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(64);
        let buf: Vec<AtomicU32> = (0..cap).map(|_| AtomicU32::new(0)).collect();
        Self {
            buf: buf.into_boxed_slice(),
            capacity: cap,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            clear_requested: AtomicBool::new(false),
        }
    }

    /// Requests the single consumer thread to discard queued samples atomically on next read.
    pub fn request_clear(&self) {
        self.clear_requested.store(true, Ordering::Release);
    }

    pub fn available_read(&self) -> usize {
        let tail = self.tail.load(Ordering::Acquire);
        let head = self.head.load(Ordering::Acquire);
        tail.wrapping_sub(head)
    }

    /// Producer-only: pushes one sample; returns `false` if full (drops newest sample rather than blocking).
    #[inline]
    pub fn push_one(&self, sample: f32) -> bool {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= self.capacity {
            return false;
        }
        let idx = tail % self.capacity;
        self.buf[idx].store(sample.to_bits(), Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    /// Producer-only: pushes a slice of samples; stops cleanly if buffer fills.
    pub fn push_slice(&self, samples: &[f32]) -> usize {
        let mut tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        let free = self.capacity.saturating_sub(tail.wrapping_sub(head));
        let count = samples.len().min(free);
        for &s in &samples[..count] {
            self.buf[tail % self.capacity].store(s.to_bits(), Ordering::Relaxed);
            tail = tail.wrapping_add(1);
        }
        if count > 0 {
            self.tail.store(tail, Ordering::Release);
        }
        count
    }

    /// Consumer-only: pops one sample if available; respects pending `request_clear()`.
    #[inline]
    pub fn pop_one(&self) -> Option<f32> {
        if self.clear_requested.swap(false, Ordering::Acquire) {
            let tail = self.tail.load(Ordering::Acquire);
            self.head.store(tail, Ordering::Release);
            return None;
        }
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let val = f32::from_bits(self.buf[head % self.capacity].load(Ordering::Relaxed));
        self.head.store(head.wrapping_add(1), Ordering::Release);
        Some(val)
    }

    /// Consumer-only: pops up to `dst.len()` samples into `dst`, returning the number read.
    pub fn pop_slice(&self, dst: &mut [f32]) -> usize {
        if self.clear_requested.swap(false, Ordering::Acquire) {
            let tail = self.tail.load(Ordering::Acquire);
            self.head.store(tail, Ordering::Release);
            return 0;
        }
        let mut head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        let avail = tail.wrapping_sub(head).min(dst.len());
        for out in &mut dst[..avail] {
            *out = f32::from_bits(self.buf[head % self.capacity].load(Ordering::Relaxed));
            head = head.wrapping_add(1);
        }
        if avail > 0 {
            self.head.store(head, Ordering::Release);
        }
        avail
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spsc_ring_wraparound_overrun_and_clear_semantics() {
        let ring = SpscRing::with_capacity(64);
        let input: Vec<f32> = (0..100).map(|i| i as f32 * 0.1).collect();
        let written = ring.push_slice(&input);
        assert_eq!(
            written, 64,
            "capacity limit drops overflow without wrap overwrite"
        );

        let mut out = [0.0f32; 32];
        assert_eq!(ring.pop_slice(&mut out), 32);
        assert!((out[0] - 0.0).abs() < 1e-6);
        assert!((out[31] - 3.1).abs() < 1e-5);

        // Now 32 more slots are free; push wraps across ring boundary.
        assert_eq!(ring.push_slice(&input[64..96]), 32);
        let mut out2 = [0.0f32; 64];
        assert_eq!(ring.pop_slice(&mut out2), 64);
        assert!((out2[0] - 3.2).abs() < 1e-5);
        assert!((out2[63] - 9.5).abs() < 1e-5);

        ring.push_one(1.23);
        ring.request_clear();
        assert_eq!(ring.pop_one(), None);
    }
}
