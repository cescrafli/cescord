//! Lock-free, allocation-free, safe single-producer single-consumer (SPSC) audio ring buffer.
//! Uses cache-line padded indices and power-of-2 bitmask indexing with race-free snapshot clearing.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

#[repr(align(64))]
struct CachePaddedUsize(AtomicUsize);

pub struct SpscRing {
    buf: Box<[AtomicU32]>,
    capacity: usize,
    mask: usize,
    head: CachePaddedUsize,
    tail: CachePaddedUsize,
    clear_target: AtomicUsize,
    clear_requested: AtomicBool,
}

impl SpscRing {
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(64).next_power_of_two();
        let buf: Vec<AtomicU32> = (0..cap).map(|_| AtomicU32::new(0)).collect();
        Self {
            buf: buf.into_boxed_slice(),
            capacity: cap,
            mask: cap - 1,
            head: CachePaddedUsize(AtomicUsize::new(0)),
            tail: CachePaddedUsize(AtomicUsize::new(0)),
            clear_target: AtomicUsize::new(0),
            clear_requested: AtomicBool::new(false),
        }
    }

    /// Snapshots `tail` before raising the clear flag so any fresh samples pushed strictly
    /// after `request_clear()` are preserved instead of being accidentally discarded.
    pub fn request_clear(&self) {
        let snap = self.tail.0.load(Ordering::Acquire);
        self.clear_target.store(snap, Ordering::Release);
        self.clear_requested.store(true, Ordering::Release);
    }

    pub fn available_read(&self) -> usize {
        let tail = self.tail.0.load(Ordering::Acquire);
        let head = self.head.0.load(Ordering::Acquire);
        tail.wrapping_sub(head)
    }

    #[inline]
    fn apply_pending_clear(&self) {
        if self.clear_requested.swap(false, Ordering::Acquire) {
            let head = self.head.0.load(Ordering::Relaxed);
            let tail = self.tail.0.load(Ordering::Acquire);
            let target = self.clear_target.load(Ordering::Acquire);
            let unread = tail.wrapping_sub(head);
            let after_target = tail.wrapping_sub(target);
            if after_target < unread {
                self.head.0.store(target, Ordering::Release);
            }
        }
    }

    /// Producer-only: pushes one sample; returns `false` if full (drops newest sample rather than blocking).
    #[inline]
    pub fn push_one(&self, sample: f32) -> bool {
        let tail = self.tail.0.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= self.capacity {
            return false;
        }
        let idx = tail & self.mask;
        self.buf[idx].store(sample.to_bits(), Ordering::Relaxed);
        self.tail.0.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    /// Producer-only: pushes a slice of samples; stops cleanly if buffer fills.
    pub fn push_slice(&self, samples: &[f32]) -> usize {
        let mut tail = self.tail.0.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        let free = self.capacity.saturating_sub(tail.wrapping_sub(head));
        let count = samples.len().min(free);
        for &s in &samples[..count] {
            self.buf[tail & self.mask].store(s.to_bits(), Ordering::Relaxed);
            tail = tail.wrapping_add(1);
        }
        if count > 0 {
            self.tail.0.store(tail, Ordering::Release);
        }
        count
    }

    /// Consumer-only: pops one sample if available; respects pending `request_clear()`.
    #[inline]
    pub fn pop_one(&self) -> Option<f32> {
        self.apply_pending_clear();
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.tail.0.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let val = f32::from_bits(self.buf[head & self.mask].load(Ordering::Relaxed));
        self.head.0.store(head.wrapping_add(1), Ordering::Release);
        Some(val)
    }

    /// Consumer-only: pops up to `dst.len()` samples into `dst`, returning the number read.
    pub fn pop_slice(&self, dst: &mut [f32]) -> usize {
        self.apply_pending_clear();
        let mut head = self.head.0.load(Ordering::Relaxed);
        let tail = self.tail.0.load(Ordering::Acquire);
        let avail = tail.wrapping_sub(head).min(dst.len());
        for out in &mut dst[..avail] {
            *out = f32::from_bits(self.buf[head & self.mask].load(Ordering::Relaxed));
            head = head.wrapping_add(1);
        }
        if avail > 0 {
            self.head.0.store(head, Ordering::Release);
        }
        avail
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spsc_ring_wraparound_overrun_and_clear_preserves_subsequent_writes() {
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

        // Samples written strictly AFTER `request_clear()` survive consumer clear.
        ring.push_one(9.99);
        ring.request_clear();
        ring.push_one(1.23);
        assert_eq!(ring.pop_one(), Some(1.23));
        assert_eq!(ring.pop_one(), None);

        // If consumer already drained past `clear_target` before noticing `clear_requested`,
        // samples pushed AFTER `request_clear()` must NEVER be discarded by wrapping arithmetic.
        let r2 = SpscRing::with_capacity(64);
        assert!(r2.push_one(0.11));
        assert!(r2.push_one(0.22));
        // Emulate request_clear snapshot at tail == 2, then producer pushes 0.33 and 0.44
        r2.request_clear();
        assert!(r2.push_one(0.33));
        assert!(r2.push_one(0.44));
        // Clear removes only pre-clear [0.11, 0.22]; 0.33 & 0.44 stay intact.
        assert_eq!(r2.pop_one(), Some(0.33));
        assert_eq!(r2.pop_one(), Some(0.44));
        // Now simulate delayed flag check after reading past snapshot:
        assert!(r2.push_one(0.55));
        r2.request_clear();
        assert!(r2.push_one(0.66));
        assert_eq!(r2.pop_one(), Some(0.66));
    }
}
