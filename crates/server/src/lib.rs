pub mod audit;
pub mod config;
pub mod connection;
pub mod rate_limit;
pub mod rooms;
pub mod storage;
pub mod text_plane;
pub mod voice_relay;

pub use audit::{SecurityAuditEvent, SecurityEventKind};
pub use config::{ServerConfig, ServerLimits};

use crate::audit::SecurityAuditLog;
use crate::connection::run_tcp_accept_loop;
use crate::rooms::SharedState;
use crate::storage::ServerStorage;
use crate::voice_relay::run_udp_relay;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, RwLock, Semaphore, oneshot};

pub struct ServerHandle {
    pub tcp_addr: SocketAddr,
    pub udp_port: u16,
    pub fingerprint: [u8; 32],
    state: Arc<SharedState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl ServerHandle {
    pub fn recent_audit_events(&self) -> Vec<SecurityAuditEvent> {
        self.state.audit.snapshot()
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub async fn start_server(config: ServerConfig) -> Result<ServerHandle, String> {
    let (storage, identity) = ServerStorage::open(
        &config.data_dir,
        config.server_name,
        config.limits.orphan_blob_ttl_ms,
    )?;
    let fingerprint = identity.fingerprint();

    let tcp_listener = TcpListener::bind(config.tcp_bind)
        .await
        .map_err(|e| format!("Gagal bind TCP {}: {e}", config.tcp_bind))?;
    let tcp_addr = tcp_listener.local_addr().map_err(|e| e.to_string())?;

    let udp_socket = Arc::new(
        UdpSocket::bind(config.udp_bind)
            .await
            .map_err(|e| format!("Gagal bind UDP {}: {e}", config.udp_bind))?,
    );
    let udp_port = udp_socket.local_addr().map_err(|e| e.to_string())?.port();

    let max_argon2 = config.limits.max_argon2_concurrent.max(1);
    let state = Arc::new(SharedState {
        storage,
        identity,
        udp_port,
        limits: config.limits,
        argon2_semaphore: Arc::new(Semaphore::new(max_argon2)),
        audit: SecurityAuditLog::default(),
        clients: RwLock::new(HashMap::new()),
        udp_peers: Mutex::new(HashMap::new()),
    });

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let udp_task = tokio::spawn(run_udp_relay(udp_socket, Arc::clone(&state)));
    tokio::spawn(run_tcp_accept_loop(
        tcp_listener,
        Arc::clone(&state),
        shutdown_rx,
        udp_task,
    ));

    Ok(ServerHandle {
        tcp_addr,
        udp_port,
        fingerprint,
        state,
        shutdown_tx: Some(shutdown_tx),
    })
}
