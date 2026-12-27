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
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{RwLock, Semaphore, watch};
use tokio::task::JoinHandle;

pub struct ServerHandle {
    pub tcp_addr: SocketAddr,
    pub udp_port: u16,
    pub fingerprint: [u8; 32],
    state: Arc<SharedState>,
    shutdown_tx: Option<watch::Sender<bool>>,
    accept_join: Option<JoinHandle<()>>,
    udp_join: Option<JoinHandle<()>>,
    gc_join: Option<JoinHandle<()>>,
}

impl ServerHandle {
    pub fn recent_audit_events(&self) -> Vec<SecurityAuditEvent> {
        self.state.audit.snapshot()
    }

    pub fn invite_code(&self) -> Result<String, String> {
        self.state
            .storage
            .users()
            .get_invite_code()
            .map_err(|e| e.to_string())
    }

    pub async fn active_client_count(&self) -> usize {
        self.state.active_client_count().await
    }

    pub async fn active_udp_peer_count(&self) -> usize {
        self.state.udp_peers.read().await.len()
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }

    pub async fn shutdown_graceful(&mut self) {
        self.shutdown();
        if let Some(h) = self.accept_join.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), h).await;
        }
        if let Some(h) = self.udp_join.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        if let Some(h) = self.gc_join.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        self.state.audit.flush_and_close();
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub async fn start_server(config: ServerConfig) -> Result<ServerHandle, String> {
    let data_dir_for_open = config.data_dir.clone();
    let server_name = config.server_name.clone();
    let orphan_ttl = config.limits.orphan_blob_ttl_ms;
    let max_orphan_per_user = config.limits.max_orphan_blob_bytes_per_user;
    let max_total_disk = config.limits.max_total_blob_disk_bytes;
    let initial_invite = config.initial_invite_code.clone();
    let (storage, identity) = tokio::task::spawn_blocking(move || {
        ServerStorage::open_with_options(
            &data_dir_for_open,
            server_name,
            orphan_ttl,
            initial_invite,
            max_orphan_per_user,
            max_total_disk,
        )
    })
    .await
    .map_err(|e| format!("Failed to join storage init worker: {e}"))?
    .map_err(|e| e.to_string())?;
    let voice_channels_set: std::collections::HashSet<cescord_proto::ChannelId> = storage
        .topology()
        .list_all_voice_channel_ids()
        .map_err(|e| e.to_string())?;
    let fingerprint = identity.fingerprint();

    let tcp_listener = TcpListener::bind(config.tcp_bind)
        .await
        .map_err(|e| format!("Failed to bind TCP {}: {e}", config.tcp_bind))?;
    let tcp_addr = tcp_listener.local_addr().map_err(|e| e.to_string())?;

    let udp_socket = Arc::new(
        UdpSocket::bind(config.udp_bind)
            .await
            .map_err(|e| format!("Failed to bind UDP {}: {e}", config.udp_bind))?,
    );
    let udp_port = udp_socket.local_addr().map_err(|e| e.to_string())?.port();

    let max_conns = config.limits.max_connections.max(1);
    let max_argon2 = config.limits.max_argon2_concurrent.max(1);
    let max_handshakes = config.limits.max_handshake_concurrent.max(1);
    let audit_path = config.data_dir.join("security_audit.jsonl");

    let state = Arc::new(SharedState {
        storage,
        identity,
        udp_port,
        limits: config.limits,
        allow_open_registration: config.allow_open_registration,
        global_upload_bytes_inflight: Arc::new(AtomicUsize::new(0)),
        active_ips: Arc::new(StdMutex::new(HashMap::new())),
        connection_semaphore: Arc::new(Semaphore::new(max_conns)),
        argon2_semaphore: Arc::new(Semaphore::new(max_argon2)),
        handshake_semaphore: Arc::new(Semaphore::new(max_handshakes)),
        user_login_locks: Arc::new(StdMutex::new(HashMap::new())),
        audit: SecurityAuditLog::with_jsonl_file(audit_path),
        clients: RwLock::new(HashMap::new()),
        udp_peers: RwLock::new(HashMap::new()),
        udp_rooms: RwLock::new(HashMap::new()),
        voice_channels: RwLock::new(voice_channels_set),
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let udp_join = tokio::spawn(run_udp_relay(
        udp_socket,
        Arc::clone(&state),
        shutdown_rx.clone(),
    ));
    let accept_join = tokio::spawn(run_tcp_accept_loop(
        tcp_listener,
        Arc::clone(&state),
        shutdown_rx.clone(),
    ));

    let gc_state = Arc::clone(&state);
    let mut gc_shutdown = shutdown_rx;
    let gc_join = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await;
        loop {
            tokio::select! {
                _ = gc_shutdown.changed() => {
                    if *gc_shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    let st = Arc::clone(&gc_state);
                    let ttl = st.limits.orphan_blob_ttl_ms;
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = st.storage.users().gc_expired_sessions();
                        st.storage.blobs().gc_orphan_blobs(ttl)
                    }).await;
                }
            }
        }
    });

    Ok(ServerHandle {
        tcp_addr,
        udp_port,
        fingerprint,
        state,
        shutdown_tx: Some(shutdown_tx),
        accept_join: Some(accept_join),
        udp_join: Some(udp_join),
        gc_join: Some(gc_join),
    })
}
