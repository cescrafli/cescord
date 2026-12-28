use crate::audit::SecurityEventKind;
use crate::rooms::{
    ClientEvictSignal, ConnectedClient, OutboundTx, QueuedFrame, SharedState, UdpPeerState,
};
use cescord_crypto::auth::random_bytes;
use cescord_crypto::e2ee_voice::{UDP_DIR_C2S, UDP_DIR_S2C, UdpVoiceReceiver, UdpVoiceSender};
use cescord_crypto::identity::HybridServerIdentity;
use cescord_crypto::transport::{
    EncryptedTcpReader, EncryptedTcpWriter, SessionKeyMaterial, read_client_hello,
    server_respond_handshake, validate_preauth_frame_len, write_preauth_frame,
};
use cescord_proto::codec::{decode_client_frame, decode_client_hello};
use cescord_proto::{
    ControlClientFrame, ControlServerFrame, MAX_AUTH_FRAME_LEN, MAX_SERVER_FRAME_LEN, ServerHello,
    UserProfile,
};

/// Shared production handshake step used by both `perform_handshake_and_auth` and `fuzz_server_framing`.
pub fn respond_to_client_hello_step(
    client_hello: &cescord_proto::ClientHello,
    identity: &HybridServerIdentity,
) -> Result<(ServerHello, SessionKeyMaterial), String> {
    server_respond_handshake(identity, client_hello).map_err(|e| e.to_string())
}

/// Synchronous pre-auth length-prefix + `ClientHello` validation + hybrid handshake step.
pub fn decode_preauth_client_hello_step(
    raw_frame: &[u8],
    identity: &HybridServerIdentity,
) -> Result<(ServerHello, SessionKeyMaterial), String> {
    if raw_frame.len() < 4 {
        return Err("handshake frame truncated before length prefix".into());
    }
    let len = validate_preauth_frame_len([raw_frame[0], raw_frame[1], raw_frame[2], raw_frame[3]])
        .map_err(|e| e.to_string())?;
    if raw_frame.len() != 4 + len {
        return Err("handshake frame length mismatch".into());
    }
    let hello = decode_client_hello(&raw_frame[4..]).map_err(|e| e.to_string())?;
    respond_to_client_hello_step(&hello, identity)
}
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

struct ByteReleaseGuard<'a>(&'a AtomicUsize, usize);

impl Drop for ByteReleaseGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::AcqRel);
    }
}

pub(super) struct AuthedConnection {
    pub(super) user_profile: UserProfile,
    pub(super) tcp_rx: EncryptedTcpReader<tokio::net::tcp::OwnedReadHalf>,
    pub(super) out_tx: OutboundTx,
    pub(super) evict: Arc<ClientEvictSignal>,
    pub(super) writer_task: JoinHandle<()>,
    pub(super) udp_session_id: u64,
    pub(super) udp_peer: Arc<UdpPeerState>,
}

async fn fail_auth_and_flush(
    out_tx: OutboundTx,
    writer_task: JoinHandle<()>,
    msg: String,
) -> Result<Option<AuthedConnection>, String> {
    let _ = out_tx
        .send(ControlServerFrame::AuthError(msg.clone()))
        .await;
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer_task).await;
    Err(msg)
}

pub(super) async fn perform_handshake_and_auth(
    stream: TcpStream,
    peer_ip: IpAddr,
    conn_id: u64,
    state: Arc<SharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<Option<AuthedConnection>, String> {
    let _ = stream.set_nodelay(true);
    let (mut raw_read, mut raw_write) = stream.into_split();
    let preauth_dur = Duration::from_secs(state.limits.preauth_timeout_secs);

    let client_hello = tokio::select! {
        _ = shutdown_rx.changed() => {
            return Ok(None);
        }
        res = tokio::time::timeout(preauth_dur, read_client_hello(&mut raw_read)) => {
            res.map_err(|_| "Hybrid PQC handshake timed out.".to_string())?
                .map_err(|e| e.to_string())?
        }
    };

    let hs_permit = tokio::select! {
        _ = shutdown_rx.changed() => return Ok(None),
        res = tokio::time::timeout(preauth_dur, Arc::clone(&state.handshake_semaphore).acquire_owned()) => {
            res.map_err(|_| "Server handshake queue is busy.".to_string())?
                .map_err(|_| "Server is shutting down.".to_string())?
        }
    };
    let st_hs = Arc::clone(&state);
    let (server_hello, keys) = tokio::task::spawn_blocking(move || {
        respond_to_client_hello_step(&client_hello, &st_hs.identity)
    })
    .await
    .map_err(|_| "Internal handshake worker error.".to_string())??;
    drop(hs_permit);

    let transcript_hash = keys.transcript_hash;
    tokio::time::timeout(
        preauth_dur,
        write_preauth_frame(&mut raw_write, &server_hello),
    )
    .await
    .map_err(|_| "ServerHello write timed out.".to_string())?
    .map_err(|e| e.to_string())?;

    let mut tcp_rx = EncryptedTcpReader::new(
        raw_read,
        keys.c2s_tcp_cipher,
        keys.rekey_chain_key.clone(),
        "c2s",
        MAX_AUTH_FRAME_LEN,
    );
    let mut tcp_tx = EncryptedTcpWriter::new(
        raw_write,
        keys.s2c_tcp_cipher,
        keys.rekey_chain_key.clone(),
        "s2c",
        MAX_SERVER_FRAME_LEN,
    );

    let evict = ClientEvictSignal::new();
    let queued_bytes = Arc::new(AtomicUsize::new(0));
    let (raw_out_tx, mut out_rx) = mpsc::channel::<QueuedFrame>(256);
    let out_tx = OutboundTx::new(raw_out_tx, Arc::clone(&queued_bytes), Arc::clone(&evict));
    let writer_queued = Arc::clone(&queued_bytes);
    let writer_task = tokio::spawn(async move {
        while let Some(item) = out_rx.recv().await {
            let _release = ByteReleaseGuard(&writer_queued, item.reserved_bytes);
            let is_rekey = matches!(item.frame, ControlServerFrame::RekeyAck);
            let is_kicked = matches!(item.frame, ControlServerFrame::Kicked(_));
            let write_failed =
                match tokio::time::timeout(Duration::from_secs(10), tcp_tx.send(&item.frame)).await
                {
                    Ok(Ok(())) => false,
                    Ok(Err(_)) | Err(_) => true,
                };
            if write_failed {
                break;
            }
            if is_rekey && tcp_tx.ratchet().is_err() {
                break;
            }
            if is_kicked {
                break;
            }
        }
    });

    let first_raw = match tokio::time::timeout(preauth_dur, tcp_rx.recv_raw()).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            drop(out_tx);
            let _ = tokio::time::timeout(Duration::from_secs(1), writer_task).await;
            return Err(e.to_string());
        }
        Err(_) => {
            drop(out_tx);
            let _ = tokio::time::timeout(Duration::from_secs(1), writer_task).await;
            return Err("Authentication timed out.".into());
        }
    };
    let first_frame = match decode_client_frame(&first_raw) {
        Ok(f) => f,
        Err(err) => return fail_auth_and_flush(out_tx, writer_task, err.to_string()).await,
    };

    let (mut user_profile, token, new_bundle) = match first_frame {
        ControlClientFrame::Register {
            username,
            display_name,
            password,
            invite_code,
            duck_color,
            public_keys,
            signed_prekey,
            auth_proof,
        } => {
            let _permit =
                match tokio::time::timeout(preauth_dur, state.argon2_semaphore.acquire()).await {
                    Ok(Ok(p)) => p,
                    Ok(Err(_)) => {
                        return fail_auth_and_flush(
                            out_tx,
                            writer_task,
                            "Server is shutting down.".into(),
                        )
                        .await;
                    }
                    Err(_) => {
                        return fail_auth_and_flush(
                            out_tx,
                            writer_task,
                            "Authentication queue is busy; try again shortly.".into(),
                        )
                        .await;
                    }
                };
            let st_clone = Arc::clone(&state);
            let res = tokio::task::spawn_blocking(move || {
                st_clone.storage.users().register_user(
                    &username,
                    &display_name,
                    &password,
                    &invite_code,
                    st_clone.allow_open_registration,
                    duck_color,
                    &public_keys,
                    &signed_prekey,
                    &transcript_hash,
                    &auth_proof,
                )
            })
            .await
            .map_err(|_| "Internal authentication worker error.".to_string())?;

            match res {
                Ok((p, tok, bundle)) => (p, tok, Some(bundle)),
                Err(err) => {
                    let msg = err.user_message().to_string();
                    state.audit.record(
                        SecurityEventKind::AuthFailed,
                        format!("Register failed from {peer_ip}: {err}"),
                    );
                    return fail_auth_and_flush(out_tx, writer_task, msg).await;
                }
            }
        }
        ControlClientFrame::Login {
            username,
            password,
            auth_proof,
        } => {
            let _permit =
                match tokio::time::timeout(preauth_dur, state.argon2_semaphore.acquire()).await {
                    Ok(Ok(p)) => p,
                    Ok(Err(_)) => {
                        return fail_auth_and_flush(
                            out_tx,
                            writer_task,
                            "Server is shutting down.".into(),
                        )
                        .await;
                    }
                    Err(_) => {
                        return fail_auth_and_flush(
                            out_tx,
                            writer_task,
                            "Authentication queue is busy; try again shortly.".into(),
                        )
                        .await;
                    }
                };
            let st_clone = Arc::clone(&state);
            let res = tokio::task::spawn_blocking(move || {
                st_clone.storage.users().login_password_signed(
                    &username,
                    &password,
                    &transcript_hash,
                    &auth_proof,
                )
            })
            .await
            .map_err(|_| "Internal authentication worker error.".to_string())?;

            match res {
                Ok((p, tok)) => (p, tok, None),
                Err(err) => {
                    let msg = err.user_message().to_string();
                    state.audit.record(
                        SecurityEventKind::AuthFailed,
                        format!("Login failed from {peer_ip}: {msg}"),
                    );
                    return fail_auth_and_flush(out_tx, writer_task, msg).await;
                }
            }
        }
        ControlClientFrame::LoginWithToken { token, auth_proof } => {
            let st_clone = Arc::clone(&state);
            let tok_copy = zeroize::Zeroizing::new(*token.as_bytes());
            let res = tokio::task::spawn_blocking(move || {
                st_clone.storage.users().login_token_signed(
                    &tok_copy,
                    &transcript_hash,
                    &auth_proof,
                )
            })
            .await
            .map_err(|_| "Internal authentication worker error.".to_string())?;

            match res {
                Ok((profile, rotated_token)) => (profile, rotated_token, None),
                Err(err) => {
                    let msg = err.user_message().to_string();
                    state.audit.record(
                        SecurityEventKind::AuthFailed,
                        format!("Token login failed from {peer_ip}: {msg}"),
                    );
                    return fail_auth_and_flush(out_tx, writer_task, msg).await;
                }
            }
        }
        _ => {
            return fail_auth_and_flush(out_tx, writer_task, "Please log in first.".into()).await;
        }
    };

    // Serialize concurrent logins for the same account across eviction, UDP slot creation,
    // snapshot build, `AuthOk` enqueue, and `state.clients` insertion.
    let _login_guard = state.acquire_user_login_guard(user_profile.id).await;
    let st_check = Arc::clone(&state);
    let uid_check = user_profile.id;
    let tok_check = zeroize::Zeroizing::new(*token.as_bytes());
    let admissible = tokio::task::spawn_blocking(move || {
        st_check
            .storage
            .users()
            .verify_active_login_admissible(uid_check, &tok_check)
    })
    .await
    .map_err(|_| "Internal authentication worker error.".to_string())?;
    match admissible {
        Ok(fresh_profile) => {
            user_profile = fresh_profile;
        }
        Err(err) => {
            return fail_auth_and_flush(out_tx, writer_task, err.user_message().to_string()).await;
        }
    }

    // Strict one-account-per-device takeover: evict any existing TCP/UDP session for this account
    // BEFORE registering the replacement session or sending AuthOk.
    state
        .evict_existing_user_session(user_profile.id, "Session replaced by a new login.")
        .await;

    let udp_peer = UdpPeerState::new(
        user_profile.id,
        UdpVoiceReceiver::new(keys.c2s_udp_voice_cipher, UDP_DIR_C2S),
        UdpVoiceSender::new(keys.s2c_udp_voice_cipher, UDP_DIR_S2C),
    );
    let udp_session_id = {
        let mut peers = state.udp_peers.write().await;
        let mut sid = 0u64;
        for _ in 0..16 {
            let candidate = u64::from_le_bytes(random_bytes::<8>().map_err(|e| e.to_string())?);
            if candidate != 0 && !peers.contains_key(&candidate) {
                sid = candidate;
                break;
            }
        }
        if sid == 0 {
            return fail_auth_and_flush(
                out_tx,
                writer_task,
                "Failed to allocate unique UDP session ID.".into(),
            )
            .await;
        }
        peers.insert(sid, Arc::clone(&udp_peer));
        sid
    };
    let mut live_users = state.live_user_list().await;
    if !live_users.iter().any(|u| u.id == user_profile.id) {
        live_users.push(user_profile.clone());
    }
    let st_snap = Arc::clone(&state);
    let uid = user_profile.id;
    let snapshot = match tokio::task::spawn_blocking(move || {
        st_snap.storage.build_snapshot_for_user(uid, live_users)
    })
    .await
    {
        Ok(Ok(snap)) => snap,
        Ok(Err(e)) => {
            state.udp_peers.write().await.remove(&udp_session_id);
            return fail_auth_and_flush(out_tx, writer_task, e.user_message().to_string()).await;
        }
        Err(_) => {
            state.udp_peers.write().await.remove(&udp_session_id);
            return fail_auth_and_flush(
                out_tx,
                writer_task,
                "Internal server worker error.".into(),
            )
            .await;
        }
    };

    // Enqueue AuthOk BEFORE inserting into `state.clients` so no concurrent PresenceDelta
    // (such as the evicted prior session's cleanup) can ever precede AuthOk on the wire.
    if let Err(err) = out_tx
        .send(ControlServerFrame::AuthOk {
            user: user_profile.clone(),
            token,
            snapshot,
            udp_session_id,
            udp_port: state.udp_port,
        })
        .await
    {
        state.udp_peers.write().await.remove(&udp_session_id);
        drop(out_tx);
        let _ = tokio::time::timeout(Duration::from_secs(1), writer_task).await;
        return Err(err);
    }

    {
        let mut clients = state.clients.write().await;
        clients.insert(
            user_profile.id,
            ConnectedClient {
                conn_id,
                profile: user_profile.clone(),
                tx: out_tx.clone(),
                evict: Arc::clone(&evict),
                slow_strikes: AtomicU8::new(0),
            },
        );
    }

    if let Some(bundle) = new_bundle {
        state
            .broadcast(ControlServerFrame::PeerBundleUpdated(bundle))
            .await;
    }
    state.broadcast_presence_delta(user_profile.id).await;

    Ok(Some(AuthedConnection {
        user_profile,
        tcp_rx,
        out_tx,
        evict,
        writer_task,
        udp_session_id,
        udp_peer,
    }))
}
