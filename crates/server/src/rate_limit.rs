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
        self.allow_cost(capacity, refill_per_sec, 1.0)
    }

    pub fn allow_cost(&mut self, capacity: f64, refill_per_sec: f64, cost: f64) -> bool {
        let elapsed = self.last.elapsed().as_secs_f64();
        self.last = Instant::now();
        self.tokens = (self.tokens + elapsed * refill_per_sec).min(capacity);
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

/// Bounded per-IP handshake rate limiter preventing unbounded HashMap OOM or CPU floods.
pub struct HandshakeRateLimiter {
    max_entries: usize,
    buckets: Mutex<HashMap<IpAddr, TokenBucket>>,
}

impl HandshakeRateLimiter {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(64),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub async fn check(&self, ip: IpAddr) -> bool {
        let mut guard = self.buckets.lock().await;
        if guard.len() >= self.max_entries && !guard.contains_key(&ip) {
            guard.retain(|_, b| b.last.elapsed().as_secs() < 90);
            if guard.len() >= self.max_entries
                && let Some(oldest_ip) = guard
                    .iter()
                    .max_by_key(|(_, b)| b.last.elapsed())
                    .map(|(k, _)| *k)
            {
                guard.remove(&oldest_ip);
            }
        }
        let entry = guard.entry(ip).or_insert_with(|| TokenBucket::new(16.0));
        entry.allow(16.0, 6.0)
    }
}
