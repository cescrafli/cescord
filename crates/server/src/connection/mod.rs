mod handshake_auth;
mod session_loop;

pub use handshake_auth::decode_preauth_client_hello_step;
pub use session_loop::{PostAuthStepOutcome, process_postauth_frame_step};

use crate::audit::SecurityEventKind;
use crate::rate_limit::HandshakeRateLimiter;
use crate::rooms::SharedState;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;

pub async fn run_tcp_accept_loop(
    tcp_listener: TcpListener,
    state: Arc<SharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let limiter = Arc::new(HandshakeRateLimiter::new(state.limits.max_rate_limit_ips));
    let mut client_tasks: JoinSet<()> = JoinSet::new();
    let mut next_conn_id: u64 = 1;

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            Some(_) = client_tasks.join_next(), if !client_tasks.is_empty() => {}
            res = tcp_listener.accept() => {
                let Ok((stream, peer_addr)) = res else { continue };
                let ip = peer_addr.ip();
                let Ok(conn_permit) = Arc::clone(&state.connection_semaphore).try_acquire_owned() else {
                    state.audit.record(
                        SecurityEventKind::ConnectionCapReached,
                        format!("Rejected {ip} (global cap={})", state.limits.max_connections),
                    );
                    continue;
                };
                let Some(ip_guard) = state.try_acquire_ip_slot(ip) else {
                    state.audit.record(
                        SecurityEventKind::ConnectionCapReached,
                        format!("Rejected {ip} (per-IP cap={})", state.limits.max_connections_per_ip),
                    );
                    continue;
                };
                if !limiter.check(ip) {
                    state.audit.record(
                        SecurityEventKind::HandshakeRateLimited,
                        format!("Rate limited {ip}"),
                    );
                    continue;
                }
                let conn_id = next_conn_id;
                next_conn_id += 1;
                let st = Arc::clone(&state);
                let client_shutdown = shutdown_rx.clone();
                client_tasks.spawn(async move {
                    let _permit = conn_permit;
                    let _ip_guard = ip_guard;
                    let _ = handle_tcp_client(stream, ip, conn_id, st, client_shutdown).await;
                });
            }
        }
    }

    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !client_tasks.is_empty() {
        if tokio::time::timeout_at(drain_deadline, client_tasks.join_next())
            .await
            .is_err()
        {
            client_tasks.abort_all();
            break;
        }
    }
}

async fn handle_tcp_client(
    stream: TcpStream,
    peer_ip: IpAddr,
    conn_id: u64,
    state: Arc<SharedState>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let Some(authed) = handshake_auth::perform_handshake_and_auth(
        stream,
        peer_ip,
        conn_id,
        Arc::clone(&state),
        shutdown_rx.clone(),
    )
    .await?
    else {
        return Ok(());
    };
    session_loop::run_authenticated_session(authed, conn_id, state, shutdown_rx).await
}
