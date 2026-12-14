use crate::crypto::hybrid_pqc::{
    client_begin_handshake, client_finish_handshake, format_fingerprint_short,
};
use crate::crypto::{
    EncryptedTcpReader, EncryptedTcpWriter, UdpVoiceCipher, read_preauth_frame, write_preauth_frame,
};
use crate::protocol::{
    ATTACHMENT_CHUNK_SIZE, ChannelId, ClientFrame, MAX_ATTACHMENT_BYTES, ServerFrame, ServerHello,
    UserId, VoicePayload, VoicePayloadKind,
};
use crate::storage::TofuTrustStore;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc};

#[derive(Clone, Debug)]
pub enum AuthRequest {
    Register {
        username: String,
        display_name: String,
        password: String,
        duck_color: [u8; 3],
    },
    Login {
        username: String,
        password: String,
    },
    LoginWithToken {
        token: [u8; 32],
    },
}

#[derive(Debug)]
pub enum ClientEvent {
    Connected(ClientConnection),
    HandshakeInfo {
        fingerprint: [u8; 32],
    },
    TofuMismatch {
        expected: [u8; 32],
        received: [u8; 32],
    },
    Server(ServerFrame),
    Voice(VoicePayload),
    LatencyMs(u64),
    RekeyEpoch(u32),
    Disconnected(String),
}

pub struct ClientConnection {
    cmd_tx: mpsc::Sender<ClientFrame>,
    pub voice_tx: mpsc::Sender<VoicePayloadKind>,
    pub server_fingerprint: [u8; 32],
    active_voice_channel: Arc<AtomicU64>,
}

impl std::fmt::Debug for ClientConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConnection")
            .field("server_fingerprint", &format_fingerprint_short(&self.server_fingerprint))
            .finish()
    }
}

impl ClientConnection {
    pub fn send(&self, frame: ClientFrame) {
        if let ClientFrame::JoinVoice { channel_id } = &frame {
            self.active_voice_channel
                .store(*channel_id, Ordering::Relaxed);
        } else if matches!(frame, ClientFrame::LeaveVoice) {
            self.active_voice_channel.store(0, Ordering::Relaxed);
        }
        let _ = self.cmd_tx.try_send(frame);
    }

    pub fn send_voice(&self, kind: VoicePayloadKind) {
        let _ = self.voice_tx.try_send(kind);
    }

    pub fn upload_file(&self, transfer_id: u64, filename: String, mime: String, bytes: Vec<u8>) -> Result<(), String> {
        if bytes.is_empty() || bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err("Ukuran file harus antara 1 byte sampai 8 MiB.".into());
        }
        let expected_blake3 = *blake3::hash(&bytes).as_bytes();
        let tx = self.cmd_tx.clone();
        tokio::spawn(async move {
            let _ = tx
                .send(ClientFrame::UploadAttachmentStart {
                    transfer_id,
                    filename,
                    mime,
                    total_bytes: bytes.len() as u64,
                    expected_blake3,
                })
                .await;
            for chunk in bytes.chunks(ATTACHMENT_CHUNK_SIZE) {
                if tx
                    .send(ClientFrame::UploadAttachmentChunk {
                        transfer_id,
                        data: chunk.to_vec(),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        Ok(())
    }
}

/// Connects over TCP, performs X25519 + ML-KEM-768 & Ed25519 + ML-DSA-65 handshake,
/// verifies TOFU pinning, authenticates, and spawns async TCP + UDP voice loops.
pub async fn connect_client(
    addr_str: &str,
    auth: AuthRequest,
    tofu_store: Option<&TofuTrustStore>,
    accept_changed_tofu: bool,
    event_tx: mpsc::UnboundedSender<ClientEvent>,
) -> Result<ClientConnection, String> {
    let tcp_addr: SocketAddr = tokio::net::lookup_host(addr_str)
        .await
        .map_err(|e| format!("Alamat server tidak valid ({addr_str}): {e}"))?
        .next()
        .ok_or_else(|| format!("Host {addr_str} tidak dapat di-resolve."))?;

    let stream = TcpStream::connect(tcp_addr)
        .await
        .map_err(|e| format!("Gagal terhubung ke {tcp_addr}: {e}"))?;
    let _ = stream.set_nodelay(true);
    let (mut raw_read, mut raw_write) = stream.into_split();

    let (hs_state, client_hello) = client_begin_handshake()?;
    write_preauth_frame(&mut raw_write, &client_hello).await?;
    let server_hello: ServerHello = read_preauth_frame(&mut raw_read).await?;

    let received_fp = crate::crypto::hybrid_pqc::composite_identity_fingerprint(
        &server_hello.ed25519_vk,
        &server_hello.mldsa65_vk,
    );

    let pinned = match tofu_store {
        Some(store) => store.get_pinned(addr_str)?,
        None => None,
    };

    if let Some(expected) = pinned
        && expected != received_fp
        && !accept_changed_tofu
    {
        let _ = event_tx.send(ClientEvent::TofuMismatch {
            expected,
            received: received_fp,
        });
        return Err(format!(
            "PERINGATAN KEAMANAN TOFU: Kunci server {} berubah dari {} menjadi {}!",
            addr_str,
            format_fingerprint_short(&expected),
            format_fingerprint_short(&received_fp)
        ));
    }

    let expected_opt = if accept_changed_tofu {
        None
    } else {
        pinned.as_ref()
    };
    let keys = client_finish_handshake(hs_state, &server_hello, expected_opt)?;
    if let Some(store) = tofu_store {
        store.pin(addr_str, &keys.server_fingerprint)?;
    }
    let _ = event_tx.send(ClientEvent::HandshakeInfo {
        fingerprint: keys.server_fingerprint,
    });

    let mut tcp_tx = EncryptedTcpWriter::new(
        raw_write,
        keys.c2s_tcp_cipher,
        keys.rekey_chain_key.clone(),
        "c2s",
    );
    let mut tcp_rx = EncryptedTcpReader::new(
        raw_read,
        keys.s2c_tcp_cipher,
        keys.rekey_chain_key.clone(),
        "s2c",
    );

    let auth_frame = match auth {
        AuthRequest::Register {
            username,
            display_name,
            password,
            duck_color,
        } => ClientFrame::Register {
            username,
            display_name,
            password,
            duck_color,
        },
        AuthRequest::Login { username, password } => ClientFrame::Login { username, password },
        AuthRequest::LoginWithToken { token } => ClientFrame::LoginWithToken { token },
    };
    tcp_tx.send(&auth_frame).await?;

    let first_reply: ServerFrame = tcp_rx.recv().await?;
    let (my_user_id, udp_session_id, udp_port) = match &first_reply {
        ServerFrame::AuthOk {
            user,
            token,
            udp_session_id,
            udp_port,
            ..
        } => {
            if let Some(store) = tofu_store {
                let _ = store.save_last_session(&crate::storage::SavedClientSession {
                    server_addr: addr_str.to_string(),
                    username: user.username.clone(),
                    token: *token,
                });
            }
            (user.id, *udp_session_id, *udp_port)
        }
        ServerFrame::AuthError(err) => return Err(err.clone()),
        other => return Err(format!("Respon login tidak terduga: {other:?}")),
    };
    let _ = event_tx.send(ClientEvent::Server(first_reply));

    let udp_remote = SocketAddr::new(tcp_addr.ip(), udp_port);
    let bind_ip = if tcp_addr.ip().is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let udp_sock = Arc::new(
        UdpSocket::bind(bind_ip)
            .await
            .map_err(|e| format!("Gagal bind UDP client: {e}"))?,
    );
    udp_sock
        .connect(udp_remote)
        .await
        .map_err(|e| format!("Gagal konek UDP ke {udp_remote}: {e}"))?;

    let udp_cipher = Arc::new(Mutex::new(UdpVoiceCipher::new(keys.udp_voice_cipher)));
    let active_voice_channel = Arc::new(AtomicU64::new(0));

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<ClientFrame>(128);
    let (voice_tx, mut voice_rx) = mpsc::channel::<VoicePayloadKind>(128);

    // Track Ping RTT
    let last_ping = Arc::new(Mutex::new((0u64, Instant::now())));

    let tx_event = event_tx.clone();
    let ping_tracker = Arc::clone(&last_ping);
    let udp_keepalive_sock = Arc::clone(&udp_sock);
    let udp_keepalive_cipher = Arc::clone(&udp_cipher);
    let voice_ch_for_tx = Arc::clone(&active_voice_channel);
    tokio::spawn(async move {
        let mut ping_seq: u64 = 1;
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(3));
        loop {
            tokio::select! {
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break };
                    let is_rekey = matches!(cmd, ClientFrame::RekeyNotice);
                    let is_join_voice = matches!(cmd, ClientFrame::JoinVoice { .. });
                    if tcp_tx.send(&cmd).await.is_err() {
                        break;
                    }
                    if is_rekey {
                        tcp_tx.ratchet();
                        let _ = tx_event.send(ClientEvent::RekeyEpoch(tcp_tx.epoch()));
                    }
                    if is_join_voice {
                        send_udp_keepalive(
                            &udp_keepalive_sock,
                            &udp_keepalive_cipher,
                            udp_session_id,
                            my_user_id,
                            voice_ch_for_tx.load(Ordering::Relaxed),
                        ).await;
                    }
                }
                _ = ticker.tick() => {
                    let seq = ping_seq;
                    ping_seq += 1;
                    {
                        let mut guard = ping_tracker.lock().await;
                        *guard = (seq, Instant::now());
                    }
                    if tcp_tx.send(&ClientFrame::Ping(seq)).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    // TCP receiver task
    let rx_event = event_tx.clone();
    let rx_ping = Arc::clone(&last_ping);
    tokio::spawn(async move {
        loop {
            match tcp_rx.recv::<ServerFrame>().await {
                Ok(ServerFrame::Pong(seq)) => {
                    let guard = rx_ping.lock().await;
                    if guard.0 == seq {
                        let ms = guard.1.elapsed().as_millis() as u64;
                        let _ = rx_event.send(ClientEvent::LatencyMs(ms));
                    }
                }
                Ok(ServerFrame::RekeyAck) => {
                    tcp_rx.ratchet();
                    let _ = rx_event.send(ClientEvent::RekeyEpoch(tcp_rx.epoch()));
                }
                Ok(frame) => {
                    let is_kicked = matches!(frame, ServerFrame::Kicked(_));
                    let _ = rx_event.send(ClientEvent::Server(frame));
                    if is_kicked {
                        break;
                    }
                }
                Err(err) => {
                    let _ = rx_event.send(ClientEvent::Disconnected(err));
                    break;
                }
            }
        }
    });

    // UDP sender task
    let udp_send_sock = Arc::clone(&udp_sock);
    let udp_send_cipher = Arc::clone(&udp_cipher);
    let voice_ch_send = Arc::clone(&active_voice_channel);
    tokio::spawn(async move {
        while let Some(kind) = voice_rx.recv().await {
            let ch: ChannelId = voice_ch_send.load(Ordering::Relaxed);
            if ch == 0 {
                continue;
            }
            let payload = VoicePayload {
                sender_id: my_user_id,
                channel_id: ch,
                kind,
            };
            if let Ok(plain) = postcard::to_allocvec(&payload) {
                let pkt = {
                    let mut c = udp_send_cipher.lock().await;
                    c.seal_packet(udp_session_id, &plain)
                };
                if let Ok(bytes) = pkt {
                    let _ = udp_send_sock.send(&bytes).await;
                }
            }
        }
    });

    // UDP receiver task
    let udp_recv_sock = Arc::clone(&udp_sock);
    let udp_recv_cipher = Arc::clone(&udp_cipher);
    let udp_event = event_tx;
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok(len) = udp_recv_sock.recv(&mut buf).await {
            let plain = {
                let mut c = udp_recv_cipher.lock().await;
                c.open_packet(udp_session_id, &buf[..len])
            };
            if let Ok(bytes) = plain
                && let Ok(voice) = postcard::from_bytes::<VoicePayload>(&bytes)
            {
                let _ = udp_event.send(ClientEvent::Voice(voice));
            }
        }
    });

    Ok(ClientConnection {
        cmd_tx,
        voice_tx,
        server_fingerprint: keys.server_fingerprint,
        active_voice_channel,
    })
}

async fn send_udp_keepalive(
    sock: &UdpSocket,
    cipher: &Mutex<UdpVoiceCipher>,
    session_id: u64,
    user_id: UserId,
    channel_id: ChannelId,
) {
    let payload = VoicePayload {
        sender_id: user_id,
        channel_id,
        kind: VoicePayloadKind::KeepAlive,
    };
    if let Ok(plain) = postcard::to_allocvec(&payload) {
        let pkt = {
            let mut guard = cipher.lock().await;
            guard.seal_packet(session_id, &plain)
        };
        if let Ok(bytes) = pkt {
            let _ = sock.send(&bytes).await;
        }
    }
}
