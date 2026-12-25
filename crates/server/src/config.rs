use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct ServerLimits {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub max_argon2_concurrent: usize,
    pub max_rate_limit_ips: usize,
    pub udp_stale_timeout_secs: u64,
    pub slow_consumer_drop_strikes: u8,
    pub orphan_blob_ttl_ms: u64,
    pub max_orphan_blob_bytes_per_user: u64,
    pub max_total_blob_disk_bytes: u64,
    pub preauth_timeout_secs: u64,
    pub idle_timeout_secs: u64,
    pub max_handshake_concurrent: usize,
    pub max_global_upload_inflight_bytes: usize,
}

impl Default for ServerLimits {
    fn default() -> Self {
        let mut limits = Self {
            max_connections: 512,
            max_connections_per_ip: 16,
            max_argon2_concurrent: 4,
            max_rate_limit_ips: 4096,
            udp_stale_timeout_secs: 30,
            slow_consumer_drop_strikes: 8,
            orphan_blob_ttl_ms: 300_000,
            max_orphan_blob_bytes_per_user: 32 * 1024 * 1024,
            max_total_blob_disk_bytes: 2 * 1024 * 1024 * 1024,
            preauth_timeout_secs: 8,
            idle_timeout_secs: 90,
            max_handshake_concurrent: 16,
            max_global_upload_inflight_bytes: 128 * 1024 * 1024,
        };
        limits.apply_env_overrides();
        limits
    }
}

impl ServerLimits {
    pub fn apply_env_overrides(&mut self) {
        if let Some(v) = read_env_parsed::<usize>("CESCORD_MAX_CONNECTIONS") {
            self.max_connections = v.max(1);
        }
        if let Some(v) = read_env_parsed::<usize>("CESCORD_MAX_CONNS_PER_IP") {
            self.max_connections_per_ip = v.max(1);
        }
        if let Some(v) = read_env_parsed::<usize>("CESCORD_MAX_ARGON2") {
            self.max_argon2_concurrent = v.max(1);
        }
        if let Some(v) = read_env_parsed::<usize>("CESCORD_MAX_RATE_LIMIT_IPS") {
            self.max_rate_limit_ips = v.max(64);
        }
        if let Some(v) = read_env_parsed::<u64>("CESCORD_UDP_STALE_SECS") {
            self.udp_stale_timeout_secs = v.max(5);
        }
        if let Some(v) = read_env_parsed::<u8>("CESCORD_SLOW_STRIKES") {
            self.slow_consumer_drop_strikes = v.max(1);
        }
        if let Some(v) = read_env_parsed::<u64>("CESCORD_ORPHAN_BLOB_TTL_MS") {
            self.orphan_blob_ttl_ms = v.max(10_000);
        }
        if let Some(v) = read_env_parsed::<u64>("CESCORD_MAX_BLOB_DISK_MB") {
            self.max_total_blob_disk_bytes = v.max(8).saturating_mul(1024 * 1024);
        }
        if let Some(v) = read_env_parsed::<u64>("CESCORD_MAX_ORPHAN_USER_MB") {
            self.max_orphan_blob_bytes_per_user = v.max(4).saturating_mul(1024 * 1024);
        }
        if let Some(v) = read_env_parsed::<u64>("CESCORD_PREAUTH_TIMEOUT_SECS") {
            self.preauth_timeout_secs = v.max(2);
        }
        if let Some(v) = read_env_parsed::<u64>("CESCORD_IDLE_TIMEOUT_SECS") {
            self.idle_timeout_secs = v.max(15);
        }
        if let Some(v) = read_env_parsed::<usize>("CESCORD_MAX_HANDSHAKES") {
            self.max_handshake_concurrent = v.max(1);
        }
        if let Some(v) = read_env_parsed::<usize>("CESCORD_MAX_GLOBAL_UPLOAD_BYTES") {
            self.max_global_upload_inflight_bytes = v.max(8 * 1024 * 1024);
        }
    }
}

fn read_env_parsed<T: std::str::FromStr>(key: &str) -> Option<T> {
    std::env::var(key).ok()?.trim().parse().ok()
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub tcp_bind: SocketAddr,
    pub udp_bind: SocketAddr,
    pub data_dir: PathBuf,
    pub server_name: String,
    pub limits: ServerLimits,
    pub initial_invite_code: Option<String>,
    pub allow_open_registration: bool,
}

impl ServerConfig {
    pub fn local_default(
        tcp_bind: SocketAddr,
        udp_bind: SocketAddr,
        data_dir: PathBuf,
        server_name: String,
    ) -> Self {
        Self {
            tcp_bind,
            udp_bind,
            data_dir,
            server_name,
            limits: ServerLimits::default(),
            initial_invite_code: None,
            allow_open_registration: false,
        }
    }
}
