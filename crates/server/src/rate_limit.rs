use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

const SHARD_COUNT: usize = 16;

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
        let now = Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * refill_per_sec).min(capacity);
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }

    pub fn last_active(&self) -> Instant {
        self.last
    }
}

/// Sharded, bounded per-IP handshake rate limiter avoiding global lock contention under IP floods.
pub struct HandshakeRateLimiter {
    per_shard_max: usize,
    shards: [Mutex<HashMap<IpAddr, TokenBucket>>; SHARD_COUNT],
}

impl HandshakeRateLimiter {
    pub fn new(max_entries: usize) -> Self {
        let per_shard_max = (max_entries.max(64) / SHARD_COUNT).max(4);
        Self {
            per_shard_max,
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }

    pub async fn check(&self, ip: IpAddr) -> bool {
        let idx = shard_index(&ip);
        let mut guard = self.shards[idx]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() >= self.per_shard_max && !guard.contains_key(&ip) {
            guard.retain(|_, b| b.last.elapsed().as_secs() < 90);
            if guard.len() >= self.per_shard_max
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

fn shard_index(ip: &IpAddr) -> usize {
    let mut hasher = DefaultHasher::new();
    ip.hash(&mut hasher);
    (hasher.finish() as usize) & (SHARD_COUNT - 1)
}
