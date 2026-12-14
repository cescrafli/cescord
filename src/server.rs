use crate::crypto::auth::random_bytes;
use crate::crypto::hybrid_pqc::{HybridServerIdentity, server_respond_handshake};
use crate::crypto::{
    EncryptedTcpReader, EncryptedTcpWriter, UdpVoiceCipher, read_preauth_frame, write_preauth_frame,
};
use crate::protocol::{
    ChannelId, ChannelInfo, ChannelKind, ClientFrame, ClientHello, MAX_ATTACHMENT_BYTES,
    ServerFrame, UserId, UserProfile, VoicePayload,
};
use crate::storage::ServerStorage;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};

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

struct ConnectedClient {
    profile: UserProfile,
    tx: mpsc::Sender<ServerFrame>,
}

struct UdpPeerState {
    user_id: UserId,
    voice_channel: Option<ChannelId>,
    deafened: bool,
    peer_addr: Option<SocketAddr>,
    cipher: UdpVoiceCipher,
}

struct PendingUpload {
    transfer_id: u64,
    filename: String,
    mime: String,
    total_bytes: usize,
    expected_blake3: [u8; 32],
    buf: Vec<u8>,
}

struct TokenBucket {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(capacity: f64) -> Self {
        Self {
            tokens: capacity,
            last: Instant::now(),
        }
    }

    fn allow(&mut self, capacity: f64, refill_per_sec: f64) -> bool {
        let elapsed = self.last.elapsed().as_secs_f64();
        self.last = Instant::now();
        self.tokens = (self.tokens + elapsed * refill_per_sec).min(capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

struct SharedState {
    storage: ServerStorage,
    identity: HybridServerIdentity,
    udp_port: u16,
    clients: RwLock<HashMap<u64, ConnectedClient>>,
    udp_peers: Mutex<HashMap<u64, UdpPeerState>>,
}

impl SharedState {
    async fn live_user_list(&self) -> Vec<UserProfile> {
        let mut base = self.storage.list_all_users().unwrap_or_default();
        let clients = self.clients.read().await;
        for user in &mut base {
            if let Some(conn) = clients.values().find(|c| c.profile.id == user.id) {
                user.online = true;
                user.voice_channel = conn.profile.voice_channel;
                user.muted = conn.profile.muted;
                user.deafened = conn.profile.deafened;
                user.status_line = conn.profile.status_line.clone();
                user.presence = conn.profile.presence;
            }
        }
        base
    }

    async fn broadcast(&self, frame: ServerFrame) {
        let targets: Vec<mpsc::Sender<ServerFrame>> = {
            let clients = self.clients.read().await;
            clients.values().map(|c| c.tx.clone()).collect()
        };
        for tx in targets {
            let _ = tx.try_send(frame.clone());
        }
    }

    /// Routes channel updates only to allowed DM participants, or everyone for public channels.
    async fn broadcast_for_channel(&self, channel: &ChannelInfo, frame: ServerFrame) {
        let targets: Vec<mpsc::Sender<ServerFrame>> = {
            let clients = self.clients.read().await;
            clients
                .values()
                .filter(|c| channel.allows_user(c.profile.id))
                .map(|c| c.tx.clone())
                .collect()
        };
        for tx in targets {
            let _ = tx.try_send(frame.clone());
        }
    }

    async fn send_to_user(&self, user_id: UserId, frame: ServerFrame) {
        let targets: Vec<mpsc::Sender<ServerFrame>> = {
            let clients = self.clients.read().await;
            clients
                .values()
                .filter(|c| c.profile.id == user_id)
                .map(|c| c.tx.clone())
                .collect()
        };
        for tx in targets {
            let _ = tx.try_send(frame.clone());
        }
    }

    async fn broadcast_presence(&self) {
        let users = self.live_user_list().await;
        self.broadcast(ServerFrame::PresenceUpdated(users)).await;
    }
}

/// Starts CesCord local TCP + UDP server and returns its bound ports and PQC fingerprint.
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

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let udp_state = Arc::clone(&state);
    let udp_task = tokio::spawn(async move {
        run_udp_relay(udp_socket, udp_state).await;
    });

    let accept_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut next_conn_id: u64 = 1;
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    udp_task.abort();
                    break;
                }
                res = tcp_listener.accept() => {
                    let Ok((stream, _peer)) = res else { continue };
                    let conn_id = next_conn_id;
                    next_conn_id += 1;
                    let st = Arc::clone(&accept_state);
                    tokio::spawn(async move {
                        let _ = handle_tcp_client(stream, conn_id, st).await;
                    });
                }
            }
        }
    });

    Ok(ServerHandle {
        tcp_addr,
        udp_port,
        fingerprint,
        shutdown_tx: Some(shutdown_tx),
    })
}

async fn run_udp_relay(socket: Arc<UdpSocket>, state: Arc<SharedState>) {
    let mut buf = [0u8; 1500];
    loop {
        let Ok((len, from_addr)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        let packet = &buf[..len];
        let Some(sess_id) = UdpVoiceCipher::peek_session_id(packet) else {
            continue;
        };

        let mut outgoing: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        {
            let mut peers = state.udp_peers.lock().await;
            let Some(sender_peer) = peers.get_mut(&sess_id) else {
                continue;
            };
            let Ok(plain) = sender_peer.cipher.open_packet(sess_id, packet) else {
                continue;
            };
            sender_peer.peer_addr = Some(from_addr);
            let sender_uid = sender_peer.user_id;
            let Some(sender_channel) = sender_peer.voice_channel else {
                continue;
            };

            let Ok(mut voice_payload) = postcard::from_bytes::<VoicePayload>(&plain) else {
                continue;
            };
            voice_payload.sender_id = sender_uid;
            voice_payload.channel_id = sender_channel;
            if matches!(voice_payload.kind, crate::protocol::VoicePayloadKind::KeepAlive) {
                continue;
            }
            let Ok(verified_plain) = postcard::to_allocvec(&voice_payload) else {
                continue;
            };

            for (&other_sess, other_peer) in peers.iter_mut() {
                if other_sess == sess_id || other_peer.deafened {
                    continue;
                }
                if other_peer.voice_channel != Some(sender_channel) {
                    continue;
                }
                let Some(dest) = other_peer.peer_addr else {
                    continue;
                };
                if let Ok(sealed) = other_peer.cipher.seal_packet(other_sess, &verified_plain) {
                    outgoing.push((dest, sealed));
                }
            }
        }

        for (dest, pkt) in outgoing {
            let _ = socket.send_to(&pkt, dest).await;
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

    let client_hello: ClientHello = tokio::time::timeout(
        Duration::from_secs(3),
        read_preauth_frame(&mut raw_read),
    )
    .await
    .map_err(|_| "Timeout handshake Hybrid PQC.".to_string())??;

    let (server_hello, keys) = server_respond_handshake(&state.identity, &client_hello)?;
    write_preauth_frame(&mut raw_write, &server_hello).await?;

    let mut tcp_rx = EncryptedTcpReader::new(
        raw_read,
        keys.c2s_tcp_cipher,
        keys.rekey_chain_key.clone(),
        "c2s",
    );
    let mut tcp_tx = EncryptedTcpWriter::new(
        raw_write,
        keys.s2c_tcp_cipher,
        keys.rekey_chain_key.clone(),
        "s2c",
    );

    let (out_tx, mut out_rx) = mpsc::channel::<ServerFrame>(256);
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            let is_rekey = matches!(frame, ServerFrame::RekeyAck);
            if tcp_tx.send(&frame).await.is_err() {
                break;
            }
            if is_rekey {
                tcp_tx.ratchet();
            }
        }
    });

    let first_frame: ClientFrame = tokio::time::timeout(Duration::from_secs(10), tcp_rx.recv())
        .await
        .map_err(|_| "Timeout autentikasi.".to_string())??;

    let (mut user_profile, token) = match first_frame {
        ClientFrame::Register {
            username,
            display_name,
            password,
            duck_color,
        } => match state
            .storage
            .register_user(&username, &display_name, &password, duck_color)
        {
            Ok(res) => res,
            Err(err) => {
                let _ = out_tx.send(ServerFrame::AuthError(err.clone())).await;
                return Err(err);
            }
        },
        ClientFrame::Login { username, password } => {
            match state.storage.login_password(&username, &password) {
                Ok(res) => res,
                Err(err) => {
                    let _ = out_tx.send(ServerFrame::AuthError(err.clone())).await;
                    return Err(err);
                }
            }
        }
        ClientFrame::LoginWithToken { token } => match state.storage.login_token(&token) {
            Ok(profile) => (profile, token),
            Err(err) => {
                let _ = out_tx.send(ServerFrame::AuthError(err.clone())).await;
                return Err(err);
            }
        },
        _ => {
            let _ = out_tx
                .send(ServerFrame::AuthError("Harap login terlebih dahulu.".into()))
                .await;
            return Err("Frame pra-login ditolak.".into());
        }
    };

    let udp_session_id = u64::from_le_bytes(random_bytes::<8>()?);
    {
        let mut peers = state.udp_peers.lock().await;
        peers.insert(
            udp_session_id,
            UdpPeerState {
                user_id: user_profile.id,
                voice_channel: None,
                deafened: false,
                peer_addr: None,
                cipher: UdpVoiceCipher::new(keys.udp_voice_cipher),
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
            },
        );
    }

    let snapshot = state
        .storage
        .build_snapshot_for_user(user_profile.id, state.live_user_list().await)?;
    let _ = out_tx
        .send(ServerFrame::AuthOk {
            user: user_profile.clone(),
            token,
            snapshot,
            udp_session_id,
            udp_port: state.udp_port,
        })
        .await;
    state.broadcast_presence().await;

    let mut bucket = TokenBucket::new(30.0);
    let mut pending_upload: Option<PendingUpload> = None;

    while let Ok(frame) = tcp_rx.recv::<ClientFrame>().await {
        if !matches!(
            frame,
            ClientFrame::UploadAttachmentChunk { .. }
                | ClientFrame::Ping(_)
                | ClientFrame::TypingStart { .. }
        ) && !bucket.allow(30.0, 12.0)
        {
            let _ = out_tx
                .send(ServerFrame::ActionError(
                    "Santai dulu, terlalu cepat mengirim perintah!".into(),
                ))
                .await;
            continue;
        }

        match frame {
            ClientFrame::Ping(ts) => {
                let _ = out_tx.send(ServerFrame::Pong(ts)).await;
            }
            ClientFrame::RekeyNotice => {
                tcp_rx.ratchet();
                let _ = out_tx.send(ServerFrame::RekeyAck).await;
            }
            ClientFrame::SendMessage {
                channel_id,
                body,
                reply_to,
                attachment,
            } => match state
                .storage
                .add_message(channel_id, &user_profile, &body, reply_to, attachment)
            {
                Ok((ch, msg)) => {
                    state
                        .broadcast_for_channel(&ch, ServerFrame::MessageAdded(msg))
                        .await;
                }
                Err(e) => {
                    let _ = out_tx.send(ServerFrame::ActionError(e)).await;
                }
            },
            ClientFrame::EditMessage {
                channel_id,
                message_id,
                new_body,
            } => match state
                .storage
                .edit_message(channel_id, message_id, &user_profile, &new_body)
            {
                Ok((ch, new_body, edited_at_ms)) => {
                    state
                        .broadcast_for_channel(
                            &ch,
                            ServerFrame::MessageEdited {
                                channel_id,
                                message_id,
                                new_body,
                                edited_at_ms,
                            },
                        )
                        .await;
                }
                Err(e) => {
                    let _ = out_tx.send(ServerFrame::ActionError(e)).await;
                }
            },
            ClientFrame::TogglePinMessage {
                channel_id,
                message_id,
            } => match state
                .storage
                .toggle_pin_message(channel_id, message_id, &user_profile)
            {
                Ok((ch, pinned)) => {
                    state
                        .broadcast_for_channel(
                            &ch,
                            ServerFrame::MessagePinned {
                                channel_id,
                                message_id,
                                pinned,
                            },
                        )
                        .await;
                }
                Err(e) => {
                    let _ = out_tx.send(ServerFrame::ActionError(e)).await;
                }
            },
            ClientFrame::DeleteMessage {
                channel_id,
                message_id,
            } => match state
                .storage
                .delete_message(channel_id, message_id, &user_profile)
            {
                Ok(ch) => {
                    state
                        .broadcast_for_channel(
                            &ch,
                            ServerFrame::MessageDeleted {
                                channel_id,
                                message_id,
                            },
                        )
                        .await;
                }
                Err(e) => {
                    let _ = out_tx.send(ServerFrame::ActionError(e)).await;
                }
            },
            ClientFrame::ToggleReaction {
                channel_id,
                message_id,
                kind,
            } => match state
                .storage
                .toggle_reaction(channel_id, message_id, user_profile.id, kind)
            {
                Ok((ch, reactions)) => {
                    state
                        .broadcast_for_channel(
                            &ch,
                            ServerFrame::ReactionUpdated {
                                channel_id,
                                message_id,
                                reactions,
                            },
                        )
                        .await;
                }
                Err(e) => {
                    let _ = out_tx.send(ServerFrame::ActionError(e)).await;
                }
            },
            ClientFrame::TypingStart { channel_id } => {
                if let Ok(Some(ch)) = state.storage.get_channel(channel_id)
                    && ch.allows_user(user_profile.id)
                {
                    state
                        .broadcast_for_channel(
                            &ch,
                            ServerFrame::UserTyping {
                                channel_id,
                                user_id: user_profile.id,
                                display_name: user_profile.display_name.clone(),
                            },
                        )
                        .await;
                }
            }
            ClientFrame::OpenDm { peer_user_id } => {
                match state.storage.open_or_create_dm(user_profile.id, peer_user_id) {
                    Ok((channel, messages)) => {
                        let frame = ServerFrame::DmOpened {
                            channel: channel.clone(),
                            messages,
                        };
                        state.send_to_user(user_profile.id, frame.clone()).await;
                        state.send_to_user(peer_user_id, frame).await;
                    }
                    Err(e) => {
                        let _ = out_tx.send(ServerFrame::ActionError(e)).await;
                    }
                }
            }
            ClientFrame::CreateGuild { name, motto } => {
                if !user_profile.role.can_manage_channels() {
                    let _ = out_tx
                        .send(ServerFrame::ActionError(
                            "Hanya Owner/Moderator yang boleh membuat server baru.".into(),
                        ))
                        .await;
                    continue;
                }
                match state.storage.create_guild(&name, &motto) {
                    Ok(g) => state.broadcast(ServerFrame::GuildCreated(g)).await,
                    Err(e) => {
                        let _ = out_tx.send(ServerFrame::ActionError(e)).await;
                    }
                }
            }
            ClientFrame::CreateChannel {
                guild_id,
                category,
                name,
                kind,
                topic,
            } => {
                if !user_profile.role.can_manage_channels() {
                    let _ = out_tx
                        .send(ServerFrame::ActionError(
                            "Hanya Owner/Moderator yang boleh buat channel.".into(),
                        ))
                        .await;
                    continue;
                }
                match state
                    .storage
                    .create_channel(guild_id, &category, &name, kind, &topic)
                {
                    Ok(ch) => state.broadcast(ServerFrame::ChannelCreated(ch)).await,
                    Err(e) => {
                        let _ = out_tx.send(ServerFrame::ActionError(e)).await;
                    }
                }
            }
            ClientFrame::DeleteChannel { channel_id } => {
                if !user_profile.role.can_manage_channels() {
                    let _ = out_tx
                        .send(ServerFrame::ActionError("Tidak punya izin hapus channel.".into()))
                        .await;
                    continue;
                }
                match state.storage.delete_channel(channel_id) {
                    Ok(()) => state.broadcast(ServerFrame::ChannelDeleted(channel_id)).await,
                    Err(e) => {
                        let _ = out_tx.send(ServerFrame::ActionError(e)).await;
                    }
                }
            }
            ClientFrame::KickUser { user_id, reason } => {
                if !user_profile.role.can_moderate_messages() || user_id == user_profile.id {
                    let _ = out_tx
                        .send(ServerFrame::ActionError("Tidak diizinkan kick pengguna ini.".into()))
                        .await;
                    continue;
                }
                state
                    .send_to_user(
                        user_id,
                        ServerFrame::Kicked(format!(
                            "Anda di-kick oleh {}: {}",
                            user_profile.display_name, reason
                        )),
                    )
                    .await;
            }
            ClientFrame::UpdateStatus { status_line } => {
                if let Ok(updated) = state.storage.update_status(user_profile.id, &status_line) {
                    user_profile.status_line = updated.status_line;
                    if let Some(c) = state.clients.write().await.get_mut(&conn_id) {
                        c.profile.status_line = user_profile.status_line.clone();
                    }
                    state.broadcast_presence().await;
                }
            }
            ClientFrame::SetPresenceStatus { status } => {
                if let Ok(updated) = state
                    .storage
                    .set_presence_status(user_profile.id, status)
                {
                    user_profile.presence = updated.presence;
                    if let Some(c) = state.clients.write().await.get_mut(&conn_id) {
                        c.profile.presence = updated.presence;
                    }
                    state.broadcast_presence().await;
                }
            }
            ClientFrame::JoinVoice { channel_id } => {
                let valid = matches!(
                    state.storage.get_channel(channel_id),
                    Ok(Some(ch)) if ch.kind == ChannelKind::WarungSuara
                );
                if !valid {
                    let _ = out_tx
                        .send(ServerFrame::ActionError("Voice channel tidak valid.".into()))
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
            ClientFrame::LeaveVoice => {
                user_profile.voice_channel = None;
                if let Some(c) = state.clients.write().await.get_mut(&conn_id) {
                    c.profile.voice_channel = None;
                }
                if let Some(p) = state.udp_peers.lock().await.get_mut(&udp_session_id) {
                    p.voice_channel = None;
                }
                state.broadcast_presence().await;
            }
            ClientFrame::SetVoiceFlags { muted, deafened } => {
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
            ClientFrame::UploadAttachmentStart {
                transfer_id,
                filename,
                mime,
                total_bytes,
                expected_blake3,
            } => {
                if total_bytes as usize > MAX_ATTACHMENT_BYTES || total_bytes == 0 {
                    let _ = out_tx
                        .send(ServerFrame::ActionError("Ukuran lampiran harus 1 B - 8 MiB.".into()))
                        .await;
                    continue;
                }
                pending_upload = Some(PendingUpload {
                    transfer_id,
                    filename,
                    mime,
                    total_bytes: total_bytes as usize,
                    expected_blake3,
                    buf: Vec::with_capacity(total_bytes as usize),
                });
                let _ = out_tx
                    .send(ServerFrame::AttachmentUploadReady { transfer_id })
                    .await;
            }
            ClientFrame::UploadAttachmentChunk { transfer_id, data } => {
                let Some(mut up) = pending_upload.take() else {
                    let _ = out_tx
                        .send(ServerFrame::ActionError("Tidak ada transfer aktif.".into()))
                        .await;
                    continue;
                };
                if up.transfer_id != transfer_id
                    || up.buf.len().saturating_add(data.len()) > up.total_bytes
                {
                    let _ = out_tx
                        .send(ServerFrame::ActionError("Chunk lampiran tidak valid.".into()))
                        .await;
                    continue;
                }
                up.buf.extend_from_slice(&data);
                if up.buf.len() == up.total_bytes {
                    match state.storage.store_attachment(
                        &up.filename,
                        &up.mime,
                        up.expected_blake3,
                        &up.buf,
                    ) {
                        Ok(meta) => {
                            let _ = out_tx
                                .send(ServerFrame::AttachmentUploaded { transfer_id, meta })
                                .await;
                        }
                        Err(e) => {
                            let _ = out_tx.send(ServerFrame::ActionError(e)).await;
                        }
                    }
                } else {
                    pending_upload = Some(up);
                }
            }
            ClientFrame::DownloadAttachment { hash } => {
                match state.storage.load_attachment(&hash) {
                    Ok((meta, bytes)) => {
                        let _ = out_tx
                            .send(ServerFrame::AttachmentData {
                                hash,
                                filename: meta.filename,
                                mime: meta.mime,
                                bytes,
                            })
                            .await;
                    }
                    Err(e) => {
                        let _ = out_tx.send(ServerFrame::ActionError(e)).await;
                    }
                }
            }
            ClientFrame::LoadOlderMessages {
                channel_id,
                before_message_id,
                limit,
            } => {
                let allowed = matches!(
                    state.storage.get_channel(channel_id),
                    Ok(Some(ch)) if ch.allows_user(user_profile.id)
                );
                if allowed {
                    let bounded = (limit as usize).clamp(1, 100);
                    if let Ok(messages) =
                        state
                            .storage
                            .load_messages(channel_id, Some(before_message_id), bounded)
                    {
                        let _ = out_tx
                            .send(ServerFrame::OlderMessages {
                                channel_id,
                                messages,
                            })
                            .await;
                    }
                }
            }
            ClientFrame::Register { .. }
            | ClientFrame::Login { .. }
            | ClientFrame::LoginWithToken { .. } => {
                let _ = out_tx
                    .send(ServerFrame::ActionError("Sudah terautentikasi.".into()))
                    .await;
            }
        }
    }

    state.clients.write().await.remove(&conn_id);
    state.udp_peers.lock().await.remove(&udp_session_id);
    state.broadcast_presence().await;
    writer_task.abort();
    Ok(())
}
