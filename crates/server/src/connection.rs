use crate::audit::SecurityEventKind;
use crate::rate_limit::{HandshakeRateLimiter, TokenBucket};
use crate::rooms::{
    ClientEvictSignal, ConnectedClient, OutboundTx, QueuedFrame, SharedState, UdpPeerState,
    role_rank,
};
use crate::text_plane::{PendingUpload, handle_text_plane_frame};
use cescord_crypto::auth::random_bytes;
use cescord_crypto::e2ee_voice::{UDP_DIR_C2S, UDP_DIR_S2C, UdpVoiceReceiver, UdpVoiceSender};
use cescord_crypto::transport::{
    EncryptedTcpReader, EncryptedTcpWriter, read_client_hello, server_respond_handshake,
    write_preauth_frame,
};
use cescord_proto::codec::decode_client_frame;
use cescord_proto::{
    ActionErrorScope, ChannelKind, ControlClientFrame, ControlServerFrame, MAX_AUTH_FRAME_LEN,
    MAX_SERVER_FRAME_LEN, Role,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};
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
                let Ok(conn_permit) = Arc::clone(&state.connection_semaphore).try_acquire_owned() else {
                    state.audit.record(
                        SecurityEventKind::ConnectionCapReached,
                        format!("Rejected {} (cap={})", peer_addr.ip(), state.limits.max_connections),
                    );
                    continue;
                };
                if !limiter.check(peer_addr.ip()) {
                    state.audit.record(
                        SecurityEventKind::HandshakeRateLimited,
                        format!("Rate limited {}", peer_addr.ip()),
                    );
                    continue;
                }
                let conn_id = next_conn_id;
                next_conn_id += 1;
                let st = Arc::clone(&state);
                let client_shutdown = shutdown_rx.clone();
                client_tasks.spawn(async move {
                    let _permit = conn_permit;
                    let _ = handle_tcp_client(stream, conn_id, st, client_shutdown).await;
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

struct ByteReleaseGuard<'a>(&'a AtomicUsize, usize);

impl Drop for ByteReleaseGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::AcqRel);
    }
}

async fn fail_auth_and_flush(
    out_tx: OutboundTx,
    writer_task: tokio::task::JoinHandle<()>,
    msg: String,
) -> Result<(), String> {
    let _ = out_tx
        .send(ControlServerFrame::AuthError(msg.clone()))
        .await;
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer_task).await;
    Err(msg)
}

async fn handle_tcp_client(
    stream: TcpStream,
    conn_id: u64,
    state: Arc<SharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let (mut raw_read, mut raw_write) = stream.into_split();
    let preauth_dur = Duration::from_secs(state.limits.preauth_timeout_secs);

    let client_hello = tokio::select! {
        _ = shutdown_rx.changed() => {
            if *shutdown_rx.borrow() {
                return Ok(());
            }
            return Ok(());
        }
        res = tokio::time::timeout(preauth_dur, read_client_hello(&mut raw_read)) => {
            res.map_err(|_| "Timeout handshake Hybrid PQC.".to_string())??
        }
    };

    let hs_permit = tokio::select! {
        _ = shutdown_rx.changed() => return Ok(()),
        res = tokio::time::timeout(preauth_dur, Arc::clone(&state.handshake_semaphore).acquire_owned()) => {
            res.map_err(|_| "Antrean handshake server sibuk.".to_string())?
                .map_err(|_| "Server sedang shutdown.".to_string())?
        }
    };
    let st_hs = Arc::clone(&state);
    let (server_hello, keys) = tokio::task::spawn_blocking(move || {
        server_respond_handshake(&st_hs.identity, &client_hello)
    })
    .await
    .map_err(|e| format!("Handshake worker error: {e}"))??;
    drop(hs_permit);

    let transcript_hash = keys.transcript_hash;
    tokio::time::timeout(
        preauth_dur,
        write_preauth_frame(&mut raw_write, &server_hello),
    )
    .await
    .map_err(|_| "Timeout tulis ServerHello.".to_string())??;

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
            if is_rekey {
                tcp_tx.ratchet();
            }
            if is_kicked {
                break;
            }
        }
    });

    let first_raw = match tokio::time::timeout(Duration::from_secs(12), tcp_rx.recv_raw()).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            drop(out_tx);
            let _ = tokio::time::timeout(Duration::from_secs(1), writer_task).await;
            return Err(e);
        }
        Err(_) => {
            drop(out_tx);
            let _ = tokio::time::timeout(Duration::from_secs(1), writer_task).await;
            return Err("Timeout autentikasi.".into());
        }
    };
    let first_frame = match decode_client_frame(&first_raw) {
        Ok(f) => f,
        Err(err) => return fail_auth_and_flush(out_tx, writer_task, err).await,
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
            .map_err(|e| format!("Argon2 worker join error: {e}"))?;

            match res {
                Ok((p, tok, bundle)) => (p, tok, Some(bundle)),
                Err(err) => {
                    state.audit.record(
                        SecurityEventKind::AuthFailed,
                        format!("Register failed: {err}"),
                    );
                    return fail_auth_and_flush(out_tx, writer_task, err).await;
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
                    return fail_auth_and_flush(out_tx, writer_task, err).await;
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
            .map_err(|e| format!("Token auth worker error: {e}"))?;

            match res {
                Ok(profile) => (profile, token, None),
                Err(err) => {
                    state.audit.record(
                        SecurityEventKind::AuthFailed,
                        format!("Token login failed: {err}"),
                    );
                    return fail_auth_and_flush(out_tx, writer_task, err).await;
                }
            }
        }
        _ => {
            return fail_auth_and_flush(out_tx, writer_task, "Harap login terlebih dahulu.".into())
                .await;
        }
    };

    let udp_session_id = u64::from_le_bytes(random_bytes::<8>()?);
    let udp_peer = UdpPeerState::new(
        user_profile.id,
        UdpVoiceReceiver::new(keys.c2s_udp_voice_cipher, UDP_DIR_C2S),
        UdpVoiceSender::new(keys.s2c_udp_voice_cipher, UDP_DIR_S2C),
    );
    {
        let mut peers = state.udp_peers.write().await;
        peers.insert(udp_session_id, Arc::clone(&udp_peer));
    }
    {
        let mut clients = state.clients.write().await;
        clients.insert(
            conn_id,
            ConnectedClient {
                profile: user_profile.clone(),
                tx: out_tx.clone(),
                evict: Arc::clone(&evict),
                slow_strikes: AtomicU8::new(0),
            },
        );
    }

    let live_users = state.live_user_list().await;
    let st_snap = Arc::clone(&state);
    let uid = user_profile.id;
    let snapshot = match tokio::task::spawn_blocking(move || {
        st_snap.storage.build_snapshot_for_user(uid, live_users)
    })
    .await
    {
        Ok(Ok(snap)) => snap,
        Ok(Err(e)) => {
            state.clients.write().await.remove(&conn_id);
            state.udp_peers.write().await.remove(&udp_session_id);
            return fail_auth_and_flush(out_tx, writer_task, e).await;
        }
        Err(e) => {
            state.clients.write().await.remove(&conn_id);
            state.udp_peers.write().await.remove(&udp_session_id);
            return fail_auth_and_flush(out_tx, writer_task, e.to_string()).await;
        }
    };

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
    state.broadcast_presence_delta(user_profile.id).await;

    let mut bucket = TokenBucket::new(40.0);
    let mut rekey_bucket = TokenBucket::new(8.0);
    let mut pending_uploads: HashMap<u64, PendingUpload> = HashMap::new();
    let mut download_tasks: JoinSet<()> = JoinSet::new();
    let download_semaphore = Arc::new(Semaphore::new(2));
    let idle_dur = Duration::from_secs(state.limits.idle_timeout_secs);
    let mut upload_gc_ticker = tokio::time::interval(Duration::from_secs(30));
    upload_gc_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let raw = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            _ = evict.notified() => break,
            _ = upload_gc_ticker.tick() => {
                pending_uploads.retain(|_, u| u.started_at.elapsed() <= Duration::from_secs(60));
                continue;
            }
            Some(_) = download_tasks.join_next(), if !download_tasks.is_empty() => continue,
            res = tokio::time::timeout(idle_dur, tcp_rx.recv_raw()) => match res {
                Ok(Ok(r)) => r,
                Ok(Err(_)) | Err(_) => break,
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

        if let Some(c) = state.clients.read().await.get(&conn_id) {
            user_profile.role = c.profile.role;
        }

        let control_frame = match handle_text_plane_frame(
            frame,
            &user_profile,
            &state,
            &out_tx,
            &mut pending_uploads,
            &mut bucket,
            &mut download_tasks,
            &download_semaphore,
        )
        .await
        {
            Ok(()) => continue,
            Err(ctrl) => *ctrl,
        };

        // Never drop `RekeyNotice` under `bucket`: sender already ratcheted `tcp_tx`, so `tcp_rx`
        // must always stay synchronized; excessive rekey floods close the session via `rekey_bucket`.
        if let ControlClientFrame::RekeyNotice = control_frame {
            tcp_rx.ratchet();
            let _ = out_tx.send(ControlServerFrame::RekeyAck).await;
            if !rekey_bucket.allow(8.0, 0.5) {
                state.audit.record(
                    SecurityEventKind::ActionRateLimited,
                    format!("Rekey flood disconnect UID {}", user_profile.id),
                );
                break;
            }
            continue;
        }

        if !matches!(control_frame, ControlClientFrame::Ping(_)) && !bucket.allow(40.0, 15.0) {
            state.audit.record(
                SecurityEventKind::ActionRateLimited,
                format!("Rate limited control command UID {}", user_profile.id),
            );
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
            ControlClientFrame::PublishSignedPrekey(spk) => {
                let st = Arc::clone(&state);
                let uid = user_profile.id;
                let res = tokio::task::spawn_blocking(move || {
                    st.storage.users().update_signed_prekey(uid, spk)
                })
                .await
                .map_err(|e| e.to_string());
                match res {
                    Ok(Ok(bundle)) => {
                        state
                            .broadcast(ControlServerFrame::PeerBundleUpdated(bundle))
                            .await;
                    }
                    Ok(Err(e)) | Err(e) => {
                        let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                    }
                }
            }
            ControlClientFrame::GetInviteCode => {
                if user_profile.role != Role::KetuaTongkrongan {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            "Hanya Ketua Tongkrongan yang dapat melihat kode undangan.".into(),
                        ))
                        .await;
                    continue;
                }
                let st = Arc::clone(&state);
                let res = tokio::task::spawn_blocking(move || st.storage.users().get_invite_code())
                    .await
                    .map_err(|e| e.to_string());
                match res {
                    Ok(Ok(code)) => {
                        let _ = out_tx
                            .send(ControlServerFrame::InviteCodeInfo {
                                invite_code: code.into(),
                            })
                            .await;
                    }
                    Ok(Err(e)) | Err(e) => {
                        let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                    }
                }
            }
            ControlClientFrame::RotateInviteCode => {
                if user_profile.role != Role::KetuaTongkrongan {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            "Hanya Ketua Tongkrongan yang dapat merotasi kode undangan.".into(),
                        ))
                        .await;
                    continue;
                }
                let st = Arc::clone(&state);
                let res =
                    tokio::task::spawn_blocking(move || st.storage.users().rotate_invite_code())
                        .await
                        .map_err(|e| e.to_string());
                match res {
                    Ok(Ok(code)) => {
                        let _ = out_tx
                            .send(ControlServerFrame::InviteCodeInfo {
                                invite_code: code.into(),
                            })
                            .await;
                    }
                    Ok(Err(e)) | Err(e) => {
                        let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                    }
                }
            }
            ControlClientFrame::CreateGuild { name, motto } => {
                if !user_profile.role.can_manage_channels() {
                    let _ = out_tx
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::CreateGuild,
                            message: "Hanya Owner/Moderator yang boleh membuat server baru.".into(),
                        })
                        .await;
                    continue;
                }
                let st = Arc::clone(&state);
                let res = tokio::task::spawn_blocking(move || {
                    st.storage.topology().create_guild(&name, &motto)
                })
                .await
                .map_err(|e| e.to_string());

                match res {
                    Ok(Ok(g)) => state.broadcast(ControlServerFrame::GuildCreated(g)).await,
                    Ok(Err(message)) | Err(message) => {
                        let _ = out_tx
                            .send(ControlServerFrame::ScopedActionError {
                                scope: ActionErrorScope::CreateGuild,
                                message,
                            })
                            .await;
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
                        .send(ControlServerFrame::ScopedActionError {
                            scope: ActionErrorScope::CreateChannel,
                            message: "Hanya Owner/Moderator yang boleh buat channel.".into(),
                        })
                        .await;
                    continue;
                }
                let st = Arc::clone(&state);
                let res = tokio::task::spawn_blocking(move || {
                    st.storage
                        .topology()
                        .create_channel(guild_id, &category, &name, kind, &topic)
                })
                .await
                .map_err(|e| e.to_string());

                match res {
                    Ok(Ok(ch)) => {
                        state
                            .broadcast(ControlServerFrame::ChannelCreated(ch))
                            .await;
                    }
                    Ok(Err(message)) | Err(message) => {
                        let _ = out_tx
                            .send(ControlServerFrame::ScopedActionError {
                                scope: ActionErrorScope::CreateChannel,
                                message,
                            })
                            .await;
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
                let st = Arc::clone(&state);
                let res = tokio::task::spawn_blocking(move || {
                    let blobs = st.storage.topology().delete_channel(channel_id)?;
                    let _ = st.storage.blobs().delete_if_unreferenced(&blobs);
                    Ok::<_, String>(())
                })
                .await
                .map_err(|e| e.to_string());

                match res {
                    Ok(Ok(())) => {
                        if user_profile.voice_channel == Some(channel_id) {
                            user_profile.voice_channel = None;
                        }
                        state
                            .evict_users_from_deleted_voice_channel(channel_id)
                            .await;
                        state
                            .broadcast(ControlServerFrame::ChannelDeleted(channel_id))
                            .await;
                    }
                    Ok(Err(e)) | Err(e) => {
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
                let st = Arc::clone(&state);
                let target_opt = tokio::task::spawn_blocking(move || {
                    st.storage.users().get_user_profile(user_id)
                })
                .await
                .ok()
                .and_then(Result::ok)
                .flatten();

                let Some(target) = target_opt else {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            "Pengguna target tidak ditemukan.".into(),
                        ))
                        .await;
                    continue;
                };
                if role_rank(user_profile.role) <= role_rank(target.role) {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            "Tidak boleh mengeluarkan pengguna dengan jabatan setara atau lebih tinggi."
                                .into(),
                        ))
                        .await;
                    continue;
                }
                state
                    .kick_and_ban_user(user_id, &user_profile.display_name, &reason)
                    .await;
                let st_b = Arc::clone(&state);
                if let Ok(Ok(banned)) =
                    tokio::task::spawn_blocking(move || st_b.storage.users().list_banned_users())
                        .await
                {
                    state
                        .broadcast_to_moderators(ControlServerFrame::BannedUsersUpdated(banned))
                        .await;
                }
            }
            ControlClientFrame::UnbanUser { user_id } => {
                if user_profile.role != Role::KetuaTongkrongan {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            "Hanya Ketua Tongkrongan yang boleh membuka blokir pengguna.".into(),
                        ))
                        .await;
                    continue;
                }
                let st = Arc::clone(&state);
                let res =
                    tokio::task::spawn_blocking(move || st.storage.users().unban_user(user_id))
                        .await
                        .map_err(|e| e.to_string());
                match res {
                    Ok(Ok(())) => {
                        state.audit.record(
                            SecurityEventKind::UserUnbanned,
                            format!("UID {user_id} unbanned by {}", user_profile.display_name),
                        );
                        state.broadcast_presence_delta(user_id).await;
                        let st_b = Arc::clone(&state);
                        if let Ok(Ok(banned)) = tokio::task::spawn_blocking(move || {
                            st_b.storage.users().list_banned_users()
                        })
                        .await
                        {
                            state
                                .broadcast_to_moderators(ControlServerFrame::BannedUsersUpdated(
                                    banned,
                                ))
                                .await;
                        }
                    }
                    Ok(Err(e)) | Err(e) => {
                        let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                    }
                }
            }
            ControlClientFrame::SetUserRole { user_id, role } => {
                if user_profile.role != Role::KetuaTongkrongan
                    || user_id == user_profile.id
                    || role == Role::KetuaTongkrongan
                {
                    let _ = out_tx
                        .send(ControlServerFrame::ActionError(
                            "Hanya Ketua Tongkrongan yang dapat mengatur jabatan Hansip/Warga."
                                .into(),
                        ))
                        .await;
                    continue;
                }
                let st = Arc::clone(&state);
                let res = tokio::task::spawn_blocking(move || {
                    st.storage.users().set_user_role(user_id, role)
                })
                .await
                .map_err(|e| e.to_string());

                match res {
                    Ok(Ok(updated)) => {
                        {
                            let mut clients = state.clients.write().await;
                            for c in clients.values_mut() {
                                if c.profile.id == user_id {
                                    c.profile.role = updated.role;
                                }
                            }
                        }
                        state.audit.record(
                            SecurityEventKind::RoleUpdated,
                            format!(
                                "UID {user_id} role set to {:?} by {}",
                                updated.role, user_profile.display_name
                            ),
                        );
                        state.broadcast_presence_delta(user_id).await;
                    }
                    Ok(Err(e)) | Err(e) => {
                        let _ = out_tx.send(ControlServerFrame::ActionError(e)).await;
                    }
                }
            }
            ControlClientFrame::UpdateStatus { status_line } => {
                let st = Arc::clone(&state);
                let uid = user_profile.id;
                let updated = tokio::task::spawn_blocking(move || {
                    st.storage.users().update_status(uid, &status_line)
                })
                .await
                .ok()
                .and_then(Result::ok);

                if let Some(updated) = updated {
                    user_profile.status_line = updated.status_line;
                    if let Some(c) = state.clients.write().await.get_mut(&conn_id) {
                        c.profile.status_line = user_profile.status_line.clone();
                    }
                    state.broadcast_presence_delta(user_profile.id).await;
                }
            }
            ControlClientFrame::SetPresenceStatus { status } => {
                let st = Arc::clone(&state);
                let uid = user_profile.id;
                let updated = tokio::task::spawn_blocking(move || {
                    st.storage.users().set_presence_status(uid, status)
                })
                .await
                .ok()
                .and_then(Result::ok);

                if let Some(updated) = updated {
                    user_profile.presence = updated.presence;
                    if let Some(c) = state.clients.write().await.get_mut(&conn_id) {
                        c.profile.presence = updated.presence;
                    }
                    state.broadcast_presence_delta(user_profile.id).await;
                }
            }
            ControlClientFrame::JoinVoice { channel_id } => {
                let st = Arc::clone(&state);
                let valid = tokio::task::spawn_blocking(move || {
                    matches!(
                        st.storage.topology().get_channel(channel_id),
                        Ok(Some(ch)) if ch.kind == ChannelKind::WarungSuara
                    )
                })
                .await
                .unwrap_or(false);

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
                state
                    .set_peer_voice_channel(udp_session_id, &udp_peer, Some(channel_id))
                    .await;
                state.broadcast_presence_delta(user_profile.id).await;
            }
            ControlClientFrame::LeaveVoice => {
                user_profile.voice_channel = None;
                if let Some(c) = state.clients.write().await.get_mut(&conn_id) {
                    c.profile.voice_channel = None;
                }
                state
                    .set_peer_voice_channel(udp_session_id, &udp_peer, None)
                    .await;
                state.broadcast_presence_delta(user_profile.id).await;
            }
            ControlClientFrame::SetVoiceFlags { muted, deafened } => {
                user_profile.muted = muted;
                user_profile.deafened = deafened;
                if let Some(c) = state.clients.write().await.get_mut(&conn_id) {
                    c.profile.muted = muted;
                    c.profile.deafened = deafened;
                }
                udp_peer.deafened.store(deafened, Ordering::Relaxed);
                state.broadcast_presence_delta(user_profile.id).await;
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

    download_tasks.abort_all();
    state.clients.write().await.remove(&conn_id);
    state.remove_udp_peer(udp_session_id).await;
    state.broadcast_presence_delta(user_profile.id).await;
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer_task).await;
    Ok(())
}
