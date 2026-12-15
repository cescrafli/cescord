use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct ServerLimits {
    pub max_connections: usize,
    pub max_argon2_concurrent: usize,
    pub max_rate_limit_ips: usize,
    pub udp_stale_timeout_secs: u64,
    pub slow_consumer_drop_strikes: u8,
    pub orphan_blob_ttl_ms: u64,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_connections: 512,
            max_argon2_concurrent: 4,
            max_rate_limit_ips: 4096,
            udp_stale_timeout_secs: 30,
            slow_consumer_drop_strikes: 8,
            orphan_blob_ttl_ms: 3_600_000,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub tcp_bind: SocketAddr,
    pub udp_bind: SocketAddr,
    pub data_dir: PathBuf,
    pub server_name: String,
    pub limits: ServerLimits,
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
        }
    }
}
