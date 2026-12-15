pub mod connection;
pub mod rate_limit;
pub mod rooms;
pub mod storage;
pub mod text_plane;
pub mod voice_relay;

use crate::connection::run_tcp_accept_loop;
use crate::rooms::SharedState;
use crate::storage::ServerStorage;
use crate::voice_relay::run_udp_relay;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, RwLock, oneshot};

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub tcp_bind: SocketAddr,
    pub udp_bind: SocketAddr,
    pub data_dir: PathBuf,
    pub server_name: String,
}

pub struct ServerHandle {
    pub tcp_addr: SocketAddr,
    pub udp_port: u16,
    pub fingerprint: [u8; 32],
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl ServerHandle {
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

/// Starts CesCord local TCP (control/text E2EE) + UDP (blind E2EE voice relay) server.
pub async fn start_server(config: ServerConfig) -> Result<ServerHandle, String> {
    let (storage, identity) = ServerStorage::open(&config.data_dir, config.server_name)?;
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

    let state = Arc::new(SharedState {
        storage,
        identity,
        udp_port,
        clients: RwLock::new(HashMap::new()),
        udp_peers: Mutex::new(HashMap::new()),
    });

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let udp_task = tokio::spawn(run_udp_relay(udp_socket, Arc::clone(&state)));
    tokio::spawn(run_tcp_accept_loop(tcp_listener, state, shutdown_rx, udp_task));

    Ok(ServerHandle {
        tcp_addr,
        udp_port,
        fingerprint,
        shutdown_tx: Some(shutdown_tx),
    })
}
