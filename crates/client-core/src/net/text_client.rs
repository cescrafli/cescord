use crate::net::ClientEvent;
use crate::net::voice_client::{SharedVoiceCrypto, send_udp_keepalive, spawn_udp_voice_loops};
use crate::store::TofuTrustStore;
use cescord_crypto::auth::sign_auth_proof;
use cescord_crypto::e2ee_text::encrypt_attachment_bytes;
use cescord_crypto::e2ee_voice::UdpVoiceCipher;
use cescord_crypto::identity::{
    HybridUserIdentity, composite_identity_fingerprint, format_fingerprint_short,
};
use cescord_crypto::tofu::{TofuDecision, evaluate_tofu};
use cescord_crypto::transport::{
    EncryptedTcpReader, EncryptedTcpWriter, client_begin_handshake, client_finish_handshake,
    read_preauth_frame, write_preauth_frame,
};
use cescord_proto::codec::decode_server_frame;
use cescord_proto::{
    ATTACHMENT_CHUNK_SIZE, ChannelId, ControlClientFrame, ControlServerFrame, MAX_ATTACHMENT_BYTES,
    MAX_AUTH_FRAME_LEN, MAX_SERVER_FRAME_LEN, ServerHello, UserId, VoicePayloadKind,
};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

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
        username: String,
        token: [u8; 32],
    },
}

pub struct EncryptedUploadTicket {
    pub transfer_id: u64,
    pub channel_id: ChannelId,
    pub sender_id: UserId,
    pub original_filename: String,
    pub mime: String,
    pub original_size_bytes: u64,
    pub file_key: [u8; 32],
    pub file_nonce: [u8; 12],
}

/// Structured task guard cancelling all spawned TCP/UDP loops automatically when a session drops.
struct SessionTaskGuard {
    handles: StdMutex<Vec<JoinHandle<()>>>,
}

impl SessionTaskGuard {
    fn new(handles: Vec<JoinHandle<()>>) -> Self {
        Self {
            handles: StdMutex::new(handles),
        }
    }
}

impl Drop for SessionTaskGuard {
    fn drop(&mut self) {
        if let Ok(guard) = self.handles.lock() {
            for h in guard.iter() {
                h.abort();
            }
        }
    }
}

pub struct ClientConnection {
    cmd_tx: mpsc::Sender<ControlClientFrame>,
    pub voice_tx: mpsc::Sender<VoicePayloadKind>,
    pub voice_crypto: Arc<SharedVoiceCrypto>,
    pub server_fingerprint: [u8; 32],
    _tasks: Arc<SessionTaskGuard>,
}

impl std::fmt::Debug for ClientConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConnection")
            .field(
                "server_fingerprint",
                &format_fingerprint_short(&self.server_fingerprint),
            )
            .finish()
    }
}

impl ClientConnection {
    pub fn send(&self, frame: ControlClientFrame) {
        if matches!(frame, ControlClientFrame::LeaveVoice) {
            self.voice_crypto.clear_active_channel();
        }
        let _ = self.cmd_tx.try_send(frame);
    }

    pub fn join_voice(&self, channel_id: ChannelId, epoch: u64) {
        self.voice_crypto
            .set_active_voice_channel(channel_id, epoch);
        let _ = self
            .cmd_tx
            .try_send(ControlClientFrame::JoinVoice { channel_id });
    }

    pub fn send_voice(&self, kind: VoicePayloadKind) {
        let _ = self.voice_tx.try_send(kind);
    }

    /// Encrypts a file locally via channel- and sender-bound E2EE ChaCha20-Poly1305 (`CCORDATT4`),
    /// verifies BLAKE3 digest of ciphertext, and streams encrypted chunks to the server.
    pub fn upload_e2ee_file(
        &self,
        channel_id: ChannelId,
        sender_id: UserId,
        transfer_id: u64,
        filename: String,
        mime: String,
        plaintext_bytes: Vec<u8>,
    ) -> Result<EncryptedUploadTicket, String> {
        if plaintext_bytes.is_empty() || plaintext_bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err("Ukuran file harus antara 1 byte sampai 8 MiB.".into());
        }
        let original_size_bytes = plaintext_bytes.len() as u64;
        let (cipher_bytes, file_key, file_nonce) =
            encrypt_attachment_bytes(&plaintext_bytes, channel_id, sender_id)?;
        let expected_blake3 = *blake3::hash(&cipher_bytes).as_bytes();
        let tx = self.cmd_tx.clone();
        let send_name = filename.clone();
        let send_mime = mime.clone();

        tokio::spawn(async move {
            let _ = tx
                .send(ControlClientFrame::UploadAttachmentStart {
                    channel_id,
                    transfer_id,
                    filename: send_name,
                    mime: send_mime,
                    total_bytes: cipher_bytes.len() as u64,
                    expected_blake3,
                })
                .await;
            for chunk in cipher_bytes.chunks(ATTACHMENT_CHUNK_SIZE) {
                if tx
                    .send(ControlClientFrame::UploadAttachmentChunk {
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

        Ok(EncryptedUploadTicket {
            transfer_id,
            channel_id,
            sender_id,
            original_filename: filename,
            mime,
            original_size_bytes,
            file_key,
            file_nonce,
        })
    }
}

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

    let received_fp =
        composite_identity_fingerprint(&server_hello.ed25519_vk, &server_hello.mldsa65_vk);

    let pinned = match tofu_store {
        Some(store) => store.get_pinned(addr_str)?,
        None => None,
    };

    if let TofuDecision::KeyMismatch { expected, received } =
        evaluate_tofu(pinned.as_ref(), &received_fp)
        && !accept_changed_tofu
    {
        let _ = event_tx.send(ClientEvent::TofuMismatch { expected, received });
        return Err(format!(
            "PERINGATAN KEAMANAN TOFU: Kunci server {} berubah dari {} menjadi {}!",
            addr_str,
            format_fingerprint_short(&expected),
            format_fingerprint_short(&received)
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

    let transcript_hash = keys.transcript_hash;
    let mut tcp_tx = EncryptedTcpWriter::new(
        raw_write,
        keys.c2s_tcp_cipher,
        keys.rekey_chain_key.clone(),
        "c2s",
        MAX_AUTH_FRAME_LEN,
    );
    let mut tcp_rx = EncryptedTcpReader::new(
        raw_read,
        keys.s2c_tcp_cipher,
        keys.rekey_chain_key.clone(),
        "s2c",
        MAX_SERVER_FRAME_LEN,
    );

    let (user_identity, register_password, auth_frame) = match auth {
        AuthRequest::Register {
            username,
            display_name,
            password,
            duck_color,
        } => {
            let id = HybridUserIdentity::generate()?;
            let lower = username.trim().to_ascii_lowercase();
            let auth_proof = sign_auth_proof(&id, &transcript_hash, &format!("register:{lower}"));
            let public_keys = id.public_keys();
            let frame = ControlClientFrame::Register {
                username,
                display_name,
                password: password.clone(),
                duck_color,
                public_keys,
                auth_proof,
            };
            (id, Some(password), frame)
        }
        AuthRequest::Login { username, password } => {
            let id = match tofu_store {
                Some(store) => store.load_user_vault(addr_str, &username, &password)?,
                None => {
                    return Err(
                        "Store identitas lokal diperlukan untuk login bertanda tangan PQC.".into(),
                    );
                }
            };
            let lower = username.trim().to_ascii_lowercase();
            let auth_proof = sign_auth_proof(&id, &transcript_hash, &format!("login:{lower}"));
            let frame = ControlClientFrame::Login {
                username,
                password,
                auth_proof,
            };
            (id, None, frame)
        }
        AuthRequest::LoginWithToken { username, token } => {
            let id = match tofu_store {
                Some(store) => {
                    let saved = store
                        .load_last_session()?
                        .ok_or_else(|| "Sesi auto-login tersimpan tidak ditemukan.".to_string())?;
                    TofuTrustStore::unlock_saved_identity(&saved)?
                }
                None => {
                    return Err("Store identitas lokal diperlukan untuk token resume.".into());
                }
            };
            let lower = username.trim().to_ascii_lowercase();
            let auth_proof = sign_auth_proof(&id, &transcript_hash, &format!("token:{lower}"));
            let frame = ControlClientFrame::LoginWithToken { token, auth_proof };
            (id, None, frame)
        }
    };

    tcp_tx.send(&auth_frame).await?;

    let first_raw = tcp_rx.recv_raw().await?;
    let first_reply = decode_server_frame(&first_raw)?;
    let (my_user_id, udp_session_id, udp_port, pinned_peers, verified_safety_peers) =
        match &first_reply {
            ControlServerFrame::AuthOk {
                user,
                token,
                udp_session_id,
                udp_port,
                ..
            } => {
                if let Some(store) = tofu_store {
                    if let Some(ref pw) = register_password {
                        store.save_user_vault(addr_str, &user.username, pw, &user_identity)?;
                    }
                    let _ =
                        store.save_last_session(addr_str, &user.username, *token, &user_identity);
                }
                let peers = match tofu_store {
                    Some(store) => store.load_all_pinned_peers(addr_str).unwrap_or_default(),
                    None => Vec::new(),
                };
                let verified = match tofu_store {
                    Some(store) => store
                        .load_verified_safety_peers(addr_str, &peers)
                        .unwrap_or_default(),
                    None => HashSet::new(),
                };
                (user.id, *udp_session_id, *udp_port, peers, verified)
            }
            ControlServerFrame::AuthError(err) => return Err(err.clone()),
            other => return Err(format!("Respon login tidak terduga: {other:?}")),
        };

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
    let voice_crypto = Arc::new(SharedVoiceCrypto::new(my_user_id));

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<ControlClientFrame>(128);
    let (voice_tx, voice_rx) = mpsc::channel::<VoicePayloadKind>(128);

    let last_ping = Arc::new(Mutex::new((0u64, Instant::now())));

    let tx_event = event_tx.clone();
    let ping_tracker = Arc::clone(&last_ping);
    let udp_ka_sock = Arc::clone(&udp_sock);
    let udp_ka_cipher = Arc::clone(&udp_cipher);
    let vc_ka = Arc::clone(&voice_crypto);
    let tcp_tx_task = tokio::spawn(async move {
        let mut ping_seq: u64 = 1;
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(3));
        loop {
            tokio::select! {
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break };
                    let is_rekey = matches!(cmd, ControlClientFrame::RekeyNotice);
                    let is_join_voice = matches!(cmd, ControlClientFrame::JoinVoice { .. });
                    if tcp_tx.send(&cmd).await.is_err() {
                        break;
                    }
                    if is_rekey {
                        tcp_tx.ratchet();
                        let _ = tx_event.send(ClientEvent::RekeyEpoch(tcp_tx.epoch()));
                    }
                    if is_join_voice {
                        send_udp_keepalive(
                            &udp_ka_sock,
                            &udp_ka_cipher,
                            udp_session_id,
                            vc_ka.active_channel(),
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
                    if tcp_tx.send(&ControlClientFrame::Ping(seq)).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let rx_event = event_tx.clone();
    let rx_ping = Arc::clone(&last_ping);
    let tcp_rx_task = tokio::spawn(async move {
        loop {
            match tcp_rx.recv_raw().await {
                Ok(raw) => match decode_server_frame(&raw) {
                    Ok(ControlServerFrame::Pong(seq)) => {
                        let guard = rx_ping.lock().await;
                        if guard.0 == seq {
                            let ms = guard.1.elapsed().as_millis() as u64;
                            let _ = rx_event.send(ClientEvent::LatencyMs(ms));
                        }
                    }
                    Ok(ControlServerFrame::RekeyAck) => {
                        tcp_rx.ratchet();
                        let _ = rx_event.send(ClientEvent::RekeyEpoch(tcp_rx.epoch()));
                    }
                    Ok(frame) => {
                        let is_kicked = matches!(frame, ControlServerFrame::Kicked(_));
                        let _ = rx_event.send(ClientEvent::Server(frame));
                        if is_kicked {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = rx_event.send(ClientEvent::Disconnected(e));
                        break;
                    }
                },
                Err(err) => {
                    let _ = rx_event.send(ClientEvent::Disconnected(err));
                    break;
                }
            }
        }
    });

    let mut handles = spawn_udp_voice_loops(
        udp_sock,
        udp_cipher,
        udp_session_id,
        Arc::clone(&voice_crypto),
        voice_rx,
        event_tx.clone(),
    );
    handles.push(tcp_tx_task);
    handles.push(tcp_rx_task);

    let tasks = Arc::new(SessionTaskGuard::new(handles));

    let conn = ClientConnection {
        cmd_tx: cmd_tx.clone(),
        voice_tx: voice_tx.clone(),
        voice_crypto: Arc::clone(&voice_crypto),
        server_fingerprint: keys.server_fingerprint,
        _tasks: Arc::clone(&tasks),
    };

    let _ = event_tx.send(ClientEvent::SessionContext {
        identity: user_identity,
        pinned_peers,
        verified_safety_peers,
        server_addr: addr_str.to_string(),
    });
    let _ = event_tx.send(ClientEvent::Connected(ClientConnection {
        cmd_tx,
        voice_tx,
        voice_crypto,
        server_fingerprint: keys.server_fingerprint,
        _tasks: tasks,
    }));
    let _ = event_tx.send(ClientEvent::Server(first_reply));

    Ok(conn)
}
