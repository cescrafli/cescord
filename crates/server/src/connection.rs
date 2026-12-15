use crate::audit::SecurityEventKind;
use crate::rate_limit::{HandshakeRateLimiter, TokenBucket};
use crate::rooms::{ConnectedClient, SharedState, UdpPeerState};
use crate::text_plane::{PendingUpload, handle_text_plane_frame};
use cescord_crypto::auth::random_bytes;
use cescord_crypto::e2ee_voice::UdpVoiceCipher;
use cescord_crypto::transport::{
    EncryptedTcpReader, EncryptedTcpWriter, read_preauth_frame, server_respond_handshake,
    write_preauth_frame,
};
use cescord_proto::codec::decode_client_frame;
use cescord_proto::{
    ChannelKind, ClientHello, ControlClientFrame, ControlServerFrame, MAX_AUTH_FRAME_LEN,
    MAX_SERVER_FRAME_LEN,
};
use std::sync::Arc;
use std::sync::atomic::AtomicU8;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, oneshot};

pub async fn run_tcp_accept_loop(
    tcp_listener: TcpListener,
    state: Arc<SharedState>,
    mut shutdown_rx: oneshot::Receiver<()>,
    udp_task: tokio::task::JoinHandle<()>,
) {
    let limiter = Arc::new(HandshakeRateLimiter::new(state.limits.max_rate_limit_ips));
    let mut next_conn_id: u64 = 1;
    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                udp_task.abort();
                break;
            }
            res = tcp_listener.accept() => {
                let Ok((stream, peer_addr)) = res else { continue };
                if state.active_client_count().await >= state.limits.max_connections {
                    state.audit.record(
                        SecurityEventKind::ConnectionCapReached,
                        format!("Rejected {} (cap={})", peer_addr.ip(), state.limits.max_connections),
                    );
                    continue;
                }
                if !limiter.check(peer_addr.ip()).await {
                    state.audit.record(
                        SecurityEventKind::HandshakeRateLimited,
                        format!("Rate limited {}", peer_addr.ip()),
                    );
                    continue;
                }
                let conn_id = next_conn_id;
                next_conn_id += 1;
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = handle_tcp_client(stream, conn_id, st).await;
                });
            }
        }
    }
}

async fn handle_tcp_client(
    stream: TcpStream,
    conn_id: u64,
    state: Arc<SharedState>,
) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let (mut raw_read, mut raw_write) = stream.into_split();

    let client_hello: ClientHello =
        tokio::time::timeout(Duration::from_secs(3), read_preauth_frame(&mut raw_read))
            .await
            .map_err(|_| "Timeout handshake Hybrid PQC.".to_string())??;

    let (server_hello, keys) = server_respond_handshake(&state.identity, &client_hello)?;
    let transcript_hash = keys.transcript_hash;
    write_preauth_frame(&mut raw_write, &server_hello).await?;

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

    let (out_tx, mut out_rx) = mpsc::channel::<ControlServerFrame>(256);
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            let is_rekey = matches!(frame, ControlServerFrame::RekeyAck);
            let is_kicked = matches!(frame, ControlServerFrame::Kicked(_));
            if tcp_tx.send(&frame).await.is_err() {
                break;
            }
            if is_rekey {
                tcp_tx.ratchet();
            }
            if is_kicked {
                break;
            }
        }
    });

    let first_raw = tokio::time::timeout(Duration::from_secs(10), tcp_rx.recv_raw())
        .await
        .map_err(|_| "Timeout autentikasi.".to_string())??;
    let first_frame = decode_client_frame(&first_raw)?;

    let (mut user_profile, token, new_bundle) = match first_frame {
        ControlClientFrame::Register {
            username,
            display_name,
            password,
            duck_color,
            public_keys,
            auth_proof,
        } => {
            let _permit = state
                .argon2_semaphore
                .acquire()
                .await
                .map_err(|_| "Server sedang shutdown.".to_string())?;
            let st_clone = Arc::clone(&state);
            let res = tokio::task::spawn_blocking(move || {
                st_clone.storage.users().register_user(
                    &username,
                    &display_name,
                    &password,
                    duck_color,
                    &public_keys,
                    &transcript_hash,
                    &auth_proof,
                )
            })
            .await
            .map_err(|e| format!("Argon2 worker join error: {e}"))?;

            match res {
                Ok((p, tok, bundle)) => (p, tok, Some(bundle)),
                Err(err) => {
                    state.audit.record(
                        SecurityEventKind::AuthFailed,
                        format!("Register failed: {err}"),
                    );
                    let _ = out_tx
                        .send(ControlServerFrame::AuthError(err.clone()))
                        .await;
                    return Err(err);
                }
            }
        }
        ControlClientFrame::Login {
            username,
            password,
            auth_proof,
        } => {
            let _permit = state
                .argon2_semaphore
                .acquire()
                .await
                .map_err(|_| "Server sedang shutdown.".to_string())?;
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
            .map_err(|e| format!("Argon2 worker join error: {e}"))?;

            match res {
                Ok((p, tok)) => (p, tok, None),
                Err(err) => {
                    state.audit.record(
                        SecurityEventKind::AuthFailed,
                        format!("Login failed: {err}"),
                    );
                    let _ = out_tx
                        .send(ControlServerFrame::AuthError(err.clone()))
                        .await;
                    return Err(err);
                }
            }
        }
        ControlClientFrame::LoginWithToken { token, auth_proof } => {
            match state
                .storage
                .users()
                .login_token_signed(&token, &transcript_hash, &auth_proof)
            {
                Ok(profile) => (profile, token, None),
                Err(err) => {
                    state.audit.record(
                        SecurityEventKind::AuthFailed,
                        format!("Token login failed: {err}"),
                    );
                    let _ = out_tx
                        .send(ControlServerFrame::AuthError(err.clone()))
                        .await;
                    return Err(err);
                }
            }
        }
        _ => {
            let _ = out_tx
                .send(ControlServerFrame::AuthError(
                    "Harap login terlebih dahulu.".into(),
                ))
                .await;
            return Err("Frame pra-login ditolak.".into());
        }
    };

    let udp_session_id = u64::from_le_bytes(random_bytes::<8>()?);
    let kick_notify = Arc::new(Notify::new());
    {
        let mut peers = state.udp_peers.lock().await;
        peers.insert(
            udp_session_id,
            UdpPeerState {
                user_id: user_profile.id,
                voice_channel: None,
                deafened: false,
                peer_addr: None,
                last_seen: Instant::now(),
                cipher: UdpVoiceCipher::new(keys.udp_voice_cipher),
                limiter: TokenBucket::new(150.0),
            },
        );
    }
    {
        let mut clients = state.clients.write().await;
        clients.insert(
            conn_id,
            ConnectedClient {
                profile: user_profile.clone(),
                tx: out_tx.clone(),
                kick_notify: Arc::clone(&kick_notify),
                slow_strikes: AtomicU8::new(0),
            },
        );
    }

    let snapshot = state
        .storage
        .build_snapshot_for_user(user_profile.id, state.live_user_list().await)?;
    let _ = out_tx
        .send(ControlServerFrame::AuthOk {
            user: user_profile.clone(),
            token,
            snapshot,
            udp_session_id,
            udp_port: state.udp_port,
        })
        .await;

    if let Some(bundle) = new_bundle {
        state
            .broadcast(ControlServerFrame::PeerBundleUpdated(bundle))
            .await;
    }
    state.broadcast_presence().await;

    let mut bucket = TokenBucket::new(30.0);
    let mut pending_upload: Option<PendingUpload> = None;

    loop {
        let raw = tokio::select! {
            _ = kick_notify.notified() => break,
            res = tcp_rx.recv_raw() => match res {
                Ok(r) => r,
                Err(_) => break,
            }
        };
        let Ok(frame) = decode_client_frame(&raw) else {
            let _ = out_tx
                .send(ControlServerFrame::ActionError(
                    "Format frame perintah ditolak validasi batas.".into(),
                ))
                .await;
            continue;
        };

        let control_frame = match handle_text_plane_frame(
            frame,
            &user_profile,
            &state,
            &out_tx,
            &mut pending_upload,
            &mut bucket,
        )
        .await
        {
            Ok(()) => continue,
            Err(ctrl) => *ctrl,
        };

        if !matches!(control_frame, ControlClientFrame::Ping(_)) && !bucket.allow(30.0, 12.0) {
            let _ = out_tx
                .send(ControlServerFrame::ActionError(
                    "Santai dulu, terlalu cepat mengirim perintah!".into(),
                ))
                .await;
            continue;
        }

        match control_frame {
            ControlClientFrame::Ping(ts) => {
                let _ = out_tx.send(ControlServerFrame::Pong(ts)).await;
            }
            ControlClientFrame::RekeyNotice => {
                tcp_rx.ratchet();
                let _ = out_tx.send(ControlServerFrame::RekeyAck).await;
            }
            ControlClientFrame::CreateGuild { name, motto } => {
                if !user_profile.role.can_manage_channels() {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            "Hanya Owner/Moderator yang boleh membuat server baru.".into(),
                        ))
                        .await;
                    continue;
                }
                match state.storage.topology().create_guild(&name, &motto) {
                    Ok(g) => state.broadcast(ControlServerFrame::GuildCreated(g)).await,
                    Err(e) => {
                        let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                    }
                }
            }
            ControlClientFrame::CreateChannel {
                guild_id,
                category,
                name,
                kind,
                topic,
            } => {
                if !user_profile.role.can_manage_channels() {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            "Hanya Owner/Moderator yang boleh buat channel.".into(),
                        ))
                        .await;
                    continue;
                }
                match state
                    .storage
                    .topology()
                    .create_channel(guild_id, &category, &name, kind, &topic)
                {
                    Ok(ch) => {
                        state
                            .broadcast(ControlServerFrame::ChannelCreated(ch))
                            .await
                    }
                    Err(e) => {
                        let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                    }
                }
            }
            ControlClientFrame::DeleteChannel { channel_id } => {
                if !user_profile.role.can_manage_channels() {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            "Tidak punya izin hapus channel.".into(),
                        ))
                        .await;
                    continue;
                }
                match state.storage.topology().delete_channel(channel_id) {
                    Ok(()) => {
                        state
                            .broadcast(ControlServerFrame::ChannelDeleted(channel_id))
                            .await
                    }
                    Err(e) => {
                        let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                    }
                }
            }
            ControlClientFrame::KickUser { user_id, reason } => {
                if !user_profile.role.can_moderate_messages() || user_id == user_profile.id {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            "Tidak diizinkan kick pengguna ini.".into(),
                        ))
                        .await;
                    continue;
                }
                state
                    .kick_user(user_id, &user_profile.display_name, &reason)
                    .await;
            }
            ControlClientFrame::UpdateStatus { status_line } => {
                if let Ok(updated) = state
                    .storage
                    .users()
                    .update_status(user_profile.id, &status_line)
                {
                    user_profile.status_line = updated.status_line;
                    if let Some(c) = state.clients.write().await.get_mut(&conn_id) {
                        c.profile.status_line = user_profile.status_line.clone();
                    }
                    state.broadcast_presence().await;
                }
            }
            ControlClientFrame::SetPresenceStatus { status } => {
                if let Ok(updated) = state
                    .storage
                    .users()
                    .set_presence_status(user_profile.id, status)
                {
                    user_profile.presence = updated.presence;
                    if let Some(c) = state.clients.write().await.get_mut(&conn_id) {
                        c.profile.presence = updated.presence;
                    }
                    state.broadcast_presence().await;
                }
            }
            ControlClientFrame::JoinVoice { channel_id } => {
                let valid = matches!(
                    state.storage.topology().get_channel(channel_id),
                    Ok(Some(ch)) if ch.kind == ChannelKind::WarungSuara
                );
                if !valid {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            "Voice channel tidak valid.".into(),
                        ))
                        .await;
                    continue;
                }
                user_profile.voice_channel = Some(channel_id);
                if let Some(c) = state.clients.write().await.get_mut(&conn_id) {
                    c.profile.voice_channel = Some(channel_id);
                }
                if let Some(p) = state.udp_peers.lock().await.get_mut(&udp_session_id) {
                    p.voice_channel = Some(channel_id);
                }
                state.broadcast_presence().await;
            }
            ControlClientFrame::LeaveVoice => {
                user_profile.voice_channel = None;
                if let Some(c) = state.clients.write().await.get_mut(&conn_id) {
                    c.profile.voice_channel = None;
                }
                if let Some(p) = state.udp_peers.lock().await.get_mut(&udp_session_id) {
                    p.voice_channel = None;
                }
                state.broadcast_presence().await;
            }
            ControlClientFrame::SetVoiceFlags { muted, deafened } => {
                user_profile.muted = muted;
                user_profile.deafened = deafened;
                if let Some(c) = state.clients.write().await.get_mut(&conn_id) {
                    c.profile.muted = muted;
                    c.profile.deafened = deafened;
                }
                if let Some(p) = state.udp_peers.lock().await.get_mut(&udp_session_id) {
                    p.deafened = deafened;
                }
                state.broadcast_presence().await;
            }
            ControlClientFrame::Register { .. }
            | ControlClientFrame::Login { .. }
            | ControlClientFrame::LoginWithToken { .. } => {
                let _ = out_tx
                    .send(ControlServerFrame::ActionError(
                        "Sudah terautentikasi.".into(),
                    ))
                    .await;
            }
            _ => {}
        }
    }

    state.clients.write().await.remove(&conn_id);
    state.udp_peers.lock().await.remove(&udp_session_id);
    state.broadcast_presence().await;
    let _ = writer_task.await;
    Ok(())
}
