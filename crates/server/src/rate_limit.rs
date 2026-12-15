use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;
use tokio::sync::Mutex;

pub struct TokenBucket {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(capacity: f64) -> Self {
        Self {
            tokens: capacity,
            last: Instant::now(),
        }
    }

    pub fn allow(&mut self, capacity: f64, refill_per_sec: f64) -> bool {
        let elapsed = self.last.elapsed().as_secs_f64();
        self.last = Instant::now();
        self.tokens = (self.tokens + elapsed * refill_per_sec).min(capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Limits per-IP PQC handshakes to mitigate CPU exhaustion floods.
pub struct HandshakeRateLimiter {
    buckets: Mutex<HashMap<IpAddr, TokenBucket>>,
}

impl Default for HandshakeRateLimiter {
    fn default() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }
}

impl HandshakeRateLimiter {
    pub async fn check(&self, ip: IpAddr) -> bool {
        let mut guard = self.buckets.lock().await;
        if guard.len() > 2048 {
            guard.retain(|_, b| b.last.elapsed().as_secs() < 120);
        }
        let entry = guard.entry(ip).or_insert_with(|| TokenBucket::new(16.0));
        entry.allow(16.0, 6.0)
    }
}
