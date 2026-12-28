use crate::core::bounded_queue::{
    CLIENT_EVENT_BACKPRESSURE_TIMEOUT, ClientEventSender, is_priority_server_frame,
};
use crate::net::ClientEvent;
use crate::net::voice_client::{SharedVoiceCrypto, spawn_udp_voice_loops};
use crate::store::{TofuTrustStore, VaultLoadSource, fp_scope_key};
use crate::{WakeupSlot, notify_wakeup_slot};
use cescord_crypto::auth::sign_auth_proof;
use cescord_crypto::e2ee_text::encrypt_attachment_bytes;
use cescord_crypto::e2ee_voice::{UDP_DIR_C2S, UDP_DIR_S2C, UdpVoiceReceiver, UdpVoiceSender};
use cescord_crypto::identity::{
    HybridUserIdentity, composite_identity_fingerprint, format_fingerprint_short,
    generate_signed_prekey,
};
use cescord_crypto::tofu::{TofuDecision, evaluate_tofu};
use cescord_crypto::transport::{
    EncryptedTcpReader, EncryptedTcpWriter, client_begin_handshake, client_finish_handshake,
    read_server_hello, write_preauth_frame,
};
use cescord_proto::codec::decode_server_frame;
use cescord_proto::{
    ATTACHMENT_CHUNK_SIZE, ChannelId, ControlClientFrame, ControlServerFrame, MAX_ATTACHMENT_BYTES,
    MAX_AUTH_FRAME_LEN, MAX_SERVER_FRAME_LEN, SecretToken, UserId, VoicePayloadKind,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub enum AuthRequest {
    Register {
        username: String,
        display_name: String,
        password: String,
        invite_code: String,
        duck_color: [u8; 3],
    },
    Login {
        username: String,
        password: String,
    },
    LoginWithToken {
        username: String,
        token: SecretToken,
    },
}

impl std::fmt::Debug for AuthRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Register {
                username,
                display_name,
                duck_color,
                ..
            } => f
                .debug_struct("Register")
                .field("username", username)
                .field("display_name", display_name)
                .field("password", &"[REDACTED]")
                .field("duck_color", duck_color)
                .finish(),
            Self::Login { username, .. } => f
                .debug_struct("Login")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::LoginWithToken { username, .. } => f
                .debug_struct("LoginWithToken")
                .field("username", username)
                .field("token", &"[REDACTED]")
                .finish(),
        }
    }
}

struct QueuedUploadJob {
    channel_id: ChannelId,
    transfer_id: u64,
    filename: String,
    mime: String,
    cipher_bytes: Vec<u8>,
    expected_blake3: [u8; 32],
}

struct UploadSyncTracker {
    ready_waiters: StdMutex<HashMap<u64, oneshot::Sender<bool>>>,
    aborted: StdMutex<VecDeque<u64>>,
}

impl UploadSyncTracker {
    fn new() -> Self {
        Self {
            ready_waiters: StdMutex::new(HashMap::new()),
            aborted: StdMutex::new(VecDeque::new()),
        }
    }

    fn register_waiter(&self, tid: u64) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();
        if let Ok(mut g) = self.ready_waiters.lock() {
            g.insert(tid, tx);
        }
        rx
    }

    fn clear_waiter(&self, tid: u64) {
        if let Ok(mut g) = self.ready_waiters.lock() {
            g.remove(&tid);
        }
    }

    fn signal_ready(&self, tid: u64) {
        if let Ok(mut g) = self.ready_waiters.lock()
            && let Some(tx) = g.remove(&tid)
        {
            let _ = tx.send(true);
        }
    }

    fn mark_failed(&self, tid: u64) {
        if let Ok(mut ab) = self.aborted.lock()
            && !ab.contains(&tid)
        {
            if ab.len() >= 64 {
                ab.pop_front();
            }
            ab.push_back(tid);
        }
        if let Ok(mut g) = self.ready_waiters.lock()
            && let Some(tx) = g.remove(&tid)
        {
            let _ = tx.send(false);
        }
    }

    fn is_aborted(&self, tid: u64) -> bool {
        self.aborted
            .lock()
            .map(|ab| ab.contains(&tid))
            .unwrap_or(false)
    }
}

fn send_priority_and_wake(tx: &ClientEventSender, wakeup: &Option<WakeupSlot>, ev: ClientEvent) {
    let _ = tx.send_priority(ev);
    if let Some(w) = wakeup {
        notify_wakeup_slot(w);
    }
}

fn send_lossy_and_wake(tx: &ClientEventSender, wakeup: &Option<WakeupSlot>, ev: ClientEvent) {
    tx.send_lossy(ev);
    if let Some(w) = wakeup {
        notify_wakeup_slot(w);
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EncryptedUploadTicket {
    pub transfer_id: u64,
    pub channel_id: ChannelId,
    pub sender_id: UserId,
    pub original_filename: String,
    pub mime: String,
    pub original_size_bytes: u64,
    pub file_key: [u8; 32],
    pub file_nonce: [u8; 12],
    #[zeroize(skip)]
    pub started_at: Instant,
}

/// Structured task guard cancelling all spawned TCP/UDP/upload loops automatically when a session drops.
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

#[derive(Clone)]
pub struct ClientConnection {
    cmd_tx: mpsc::Sender<ControlClientFrame>,
    upload_job_tx: mpsc::Sender<QueuedUploadJob>,
    pub voice_tx: mpsc::Sender<VoicePayloadKind>,
    pub voice_crypto: Arc<SharedVoiceCrypto>,
    ka_notify: Arc<Notify>,
    last_rekey_sent: Arc<StdMutex<Option<Instant>>>,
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
    pub fn try_send_checked(&self, frame: ControlClientFrame) -> Result<(), String> {
        if matches!(frame, ControlClientFrame::LeaveVoice) {
            self.voice_crypto.clear_active_channel();
        }
        if matches!(frame, ControlClientFrame::RekeyNotice) {
            let throttled = self
                .last_rekey_sent
                .lock()
                .ok()
                .is_some_and(|g| g.is_some_and(|t| t.elapsed() < Duration::from_secs(2)));
            if throttled {
                return Err(
                    "Please wait 2 seconds before rotating the transport key again.".into(),
                );
            }
            self.cmd_tx
                .try_send(frame)
                .map_err(|e| format!("Control queue full or disconnected: {e}"))?;
            if let Ok(mut guard) = self.last_rekey_sent.lock() {
                *guard = Some(Instant::now());
            }
            return Ok(());
        }
        self.cmd_tx
            .try_send(frame)
            .map_err(|e| format!("Control queue full or disconnected: {e}"))
    }

    pub fn send(&self, frame: ControlClientFrame) {
        let _ = self.try_send_checked(frame);
    }

    pub fn join_voice(&self, channel_id: ChannelId, epoch: u64) {
        if self
            .try_send_checked(ControlClientFrame::JoinVoice { channel_id })
            .is_ok()
        {
            self.voice_crypto
                .set_active_voice_channel(channel_id, epoch);
            self.ka_notify.notify_one();
        }
    }

    pub fn send_voice(&self, kind: VoicePayloadKind) {
        let _ = self.voice_tx.try_send(kind);
    }

    pub fn stream_prepared_upload(
        &self,
        ticket: &EncryptedUploadTicket,
        cipher_bytes: Vec<u8>,
        expected_blake3: [u8; 32],
    ) -> Result<(), String> {
        self.upload_job_tx
            .try_send(QueuedUploadJob {
                channel_id: ticket.channel_id,
                transfer_id: ticket.transfer_id,
                filename: ticket.original_filename.clone(),
                mime: ticket.mime.clone(),
                cipher_bytes,
                expected_blake3,
            })
            .map_err(|e| format!("Upload queue full or disconnected: {e}"))
    }

    /// Encrypts a file locally via channel- and sender-bound E2EE ChaCha20-Poly1305 (`CCORDATT4`),
    /// verifies BLAKE3 digest of ciphertext, and streams encrypted chunks through the backpressured upload lane
    /// using the stored Tokio runtime handle (safe to call from the GUI thread).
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
            return Err("File size must be between 1 byte and 8 MiB.".into());
        }
        let original_size_bytes = plaintext_bytes.len() as u64;
        let (cipher_bytes, file_key, file_nonce) =
            encrypt_attachment_bytes(&plaintext_bytes, channel_id, sender_id)
                .map_err(|e| e.to_string())?;
        let expected_blake3 = *blake3::hash(&cipher_bytes).as_bytes();
        let ticket = EncryptedUploadTicket {
            transfer_id,
            channel_id,
            sender_id,
            original_filename: filename,
            mime,
            original_size_bytes,
            file_key,
            file_nonce,
            started_at: Instant::now(),
        };
        self.stream_prepared_upload(&ticket, cipher_bytes, expected_blake3)?;
        Ok(ticket)
    }
}

#[derive(Clone, Debug)]
pub enum ConnectError {
    AuthRejected(String),
    Other(String),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AuthRejected(msg) | Self::Other(msg) => f.write_str(msg),
        }
    }
}

impl From<String> for ConnectError {
    fn from(msg: String) -> Self {
        Self::Other(msg)
    }
}

pub async fn connect_client(
    addr_str: &str,
    auth: AuthRequest,
    tofu_store: Option<Arc<TofuTrustStore>>,
    expected_override_fp: Option<[u8; 32]>,
    event_tx: ClientEventSender,
    wakeup: Option<WakeupSlot>,
) -> Result<ClientConnection, ConnectError> {
    let connect_timeout = Duration::from_secs(8);
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(connect_timeout, tokio::net::lookup_host(addr_str))
            .await
            .map_err(|_| format!("Timed out resolving host '{addr_str}'."))?
            .map_err(|e| format!("Invalid server address ({addr_str}): {e}"))?
            .collect();
    if addrs.is_empty() {
        return Err(format!("Host {addr_str} could not be resolved.").into());
    }

    let connect_deadline = tokio::time::Instant::now() + connect_timeout;
    let mut last_conn_err = None;
    let mut connected = None;
    for candidate in addrs {
        let rem = connect_deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            last_conn_err = Some(format!("Timed out connecting TCP to {addr_str}."));
            break;
        }
        match tokio::time::timeout(rem, TcpStream::connect(candidate)).await {
            Ok(Ok(s)) => {
                connected = Some((candidate, s));
                break;
            }
            Ok(Err(e)) => last_conn_err = Some(format!("Failed connecting to {candidate}: {e}")),
            Err(_) => last_conn_err = Some(format!("Timed out connecting TCP to {candidate}.")),
        }
    }
    let (tcp_addr, stream) = connected.ok_or_else(|| {
        last_conn_err.unwrap_or_else(|| format!("Failed connecting to {addr_str}."))
    })?;
    let _ = stream.set_nodelay(true);
    let (mut raw_read, mut raw_write) = stream.into_split();

    let (hs_state, client_hello) = client_begin_handshake().map_err(|e| e.to_string())?;
    tokio::time::timeout(
        connect_timeout,
        write_preauth_frame(&mut raw_write, &client_hello),
    )
    .await
    .map_err(|_| "Timed out sending ClientHello.".to_string())?
    .map_err(|e| e.to_string())?;
    let server_hello = tokio::time::timeout(connect_timeout, read_server_hello(&mut raw_read))
        .await
        .map_err(|_| "Timed out waiting for ServerHello.".to_string())?
        .map_err(|e| e.to_string())?;

    let received_fp =
        composite_identity_fingerprint(&server_hello.ed25519_vk, &server_hello.mldsa65_vk);

    let pinned = if let Some(ref store) = tofu_store {
        let st = Arc::clone(store);
        let addr_own = addr_str.to_string();
        tokio::task::spawn_blocking(move || st.get_pinned(&addr_own))
            .await
            .map_err(|e| format!("Store worker error: {e}"))??
    } else {
        None
    };

    let expected_opt = match expected_override_fp {
        Some(approved_fp) => {
            if received_fp != approved_fp {
                send_priority_and_wake(
                    &event_tx,
                    &wakeup,
                    ClientEvent::TofuMismatch {
                        addr: addr_str.to_string(),
                        expected: pinned.unwrap_or(approved_fp),
                        received: received_fp,
                    },
                );
                let mut g_err = format!(
                    "SECURITY WARNING (TOFU): Server key for {} changed again during override (expected {}, received {})!",
                    addr_str,
                    format_fingerprint_short(&approved_fp),
                    format_fingerprint_short(&received_fp)
                );
                return Err(ConnectError::Other(std::mem::take(&mut g_err)));
            }
            Some(approved_fp)
        }
        None => {
            if let TofuDecision::KeyMismatch { expected, received } =
                evaluate_tofu(pinned.as_ref(), &received_fp)
            {
                send_priority_and_wake(
                    &event_tx,
                    &wakeup,
                    ClientEvent::TofuMismatch {
                        addr: addr_str.to_string(),
                        expected,
                        received,
                    },
                );
                let mut g_err = format!(
                    "SECURITY WARNING (TOFU): Server key for {} changed from {} to {}!",
                    addr_str,
                    format_fingerprint_short(&expected),
                    format_fingerprint_short(&received)
                );
                return Err(ConnectError::Other(std::mem::take(&mut g_err)));
            }
            pinned
        }
    };

    let keys = client_finish_handshake(hs_state, &server_hello, expected_opt.as_ref())
        .map_err(|e| e.to_string())?;
    if let Some(ref store) = tofu_store {
        let st = Arc::clone(store);
        let addr_own = addr_str.to_string();
        let fp = keys.server_fingerprint;
        tokio::task::spawn_blocking(move || st.pin(&addr_own, &fp))
            .await
            .map_err(|e| format!("Store worker error: {e}"))??;
    }
    send_priority_and_wake(
        &event_tx,
        &wakeup,
        ClientEvent::HandshakeInfo {
            fingerprint: keys.server_fingerprint,
        },
    );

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

    let server_fp = Some(keys.server_fingerprint);
    let now_ms = now_unix_ms();
    let (user_identity, register_info, auth_frame) = match &auth {
        AuthRequest::Register {
            username,
            display_name,
            password,
            invite_code,
            duck_color,
        } => {
            let id = HybridUserIdentity::generate().map_err(|e| e.to_string())?;
            let (first_spk_sec, first_spk_bundle) =
                generate_signed_prekey(&id, 1, now_ms).map_err(|e| e.to_string())?;
            // Stage vault and initial prekey under `staging:fp:<hex>` before transmitting Register:
            // refuses overwriting any confirmed permanent vault and avoids orphaned server accounts.
            let reg_username = username.clone();
            if let Some(ref store) = tofu_store {
                let st = Arc::clone(store);
                let addr_own = addr_str.to_string();
                let fp_val = keys.server_fingerprint;
                let uname_own = username.clone();
                let pw_own = Zeroizing::new(password.clone());
                let id_own = id.clone();
                let spk_bytes = Zeroizing::new(first_spk_sec.to_secret_bytes().to_vec());
                let reg_ms = now_ms;
                tokio::task::spawn_blocking(move || -> Result<(), String> {
                    let spk =
                        cescord_crypto::identity::HybridSignedPrekeySecret::from_secret_bytes(
                            &spk_bytes,
                        )
                        .map_err(|e| e.to_string())?;
                    st.stage_new_registration(
                        &addr_own, &fp_val, &uname_own, &pw_own, &id_own, 1, reg_ms, &spk,
                    )
                })
                .await
                .map_err(|e| format!("Pre-register vault persist worker error: {e}"))??;
            }
            let lower = username.trim().to_ascii_lowercase();
            let auth_proof = sign_auth_proof(&id, &transcript_hash, &format!("register:{lower}"));
            let public_keys = id.public_keys();
            let frame = ControlClientFrame::Register {
                username: username.clone(),
                display_name: display_name.clone(),
                password: password.clone().into(),
                invite_code: invite_code.clone().into(),
                duck_color: *duck_color,
                public_keys,
                signed_prekey: first_spk_bundle,
                auth_proof,
            };
            (id, Some((reg_username, true, Some(first_spk_sec))), frame)
        }
        AuthRequest::Login { username, password } => {
            let Some(ref store) = tofu_store else {
                return Err(ConnectError::Other(
                    "Local identity store is required for PQC-signed login.".into(),
                ));
            };
            let st = Arc::clone(store);
            let addr_own = addr_str.to_string();
            let u_own = username.clone();
            let p_own = Zeroizing::new(password.clone());
            let (id, src) = tokio::task::spawn_blocking(move || {
                st.load_user_vault_with_source(&addr_own, server_fp.as_ref(), &u_own, &p_own)
            })
            .await
            .map_err(|e| format!("Vault unlock worker error: {e}"))??;
            let lower = username.trim().to_ascii_lowercase();
            let auth_proof = sign_auth_proof(&id, &transcript_hash, &format!("login:{lower}"));
            let frame = ControlClientFrame::Login {
                username: username.clone(),
                password: password.clone().into(),
                auth_proof,
            };
            let pending_stage =
                (src == VaultLoadSource::Staging).then(|| (username.clone(), false, None));
            (id, pending_stage, frame)
        }
        AuthRequest::LoginWithToken { username, token } => {
            let Some(ref store) = tofu_store else {
                return Err(ConnectError::Other(
                    "Local identity store is required for token resume.".into(),
                ));
            };
            let st = Arc::clone(store);
            let expected_fp = keys.server_fingerprint;
            let expected_user = username.clone();
            let expected_tok = token.clone();
            let id_res = tokio::task::spawn_blocking(move || {
                let res = (|| -> Result<HybridUserIdentity, String> {
                    let (saved, saved_tok) = st
                        .load_last_session()?
                        .ok_or_else(|| "Saved auto-login session not found.".to_string())?;
                    if saved.server_fp != Some(expected_fp)
                        || !saved.username.eq_ignore_ascii_case(&expected_user)
                        || saved_tok.as_bytes() != expected_tok.as_bytes()
                    {
                        return Err(
                            "Saved session does not match this server fingerprint or account."
                                .into(),
                        );
                    }
                    st.unlock_saved_identity(&saved)
                })();
                if res.is_err() {
                    let _ = st.clear_last_session();
                }
                res
            })
            .await
            .map_err(|e| format!("Session keystore worker error: {e}"))?;
            let id = match id_res {
                Ok(id) => id,
                Err(err) => {
                    send_priority_and_wake(
                        &event_tx,
                        &wakeup,
                        ClientEvent::Server(ControlServerFrame::AuthError(err.clone())),
                    );
                    return Err(ConnectError::AuthRejected(err));
                }
            };
            let lower = username.trim().to_ascii_lowercase();
            let auth_proof = sign_auth_proof(&id, &transcript_hash, &format!("token:{lower}"));
            let frame = ControlClientFrame::LoginWithToken {
                token: token.clone(),
                auth_proof,
            };
            (id, None, frame)
        }
    };
    drop(auth);

    tokio::time::timeout(connect_timeout, tcp_tx.send(&auth_frame))
        .await
        .map_err(|_| "Timed out sending authentication frame.".to_string())?
        .map_err(|e| e.to_string())?;
    drop(auth_frame);

    let first_raw = tokio::time::timeout(Duration::from_secs(12), tcp_rx.recv_raw())
        .await
        .map_err(|_| "Timed out waiting for authentication response.".to_string())?
        .map_err(|e| e.to_string())?;
    let first_reply = decode_server_frame(&first_raw).map_err(|e| e.to_string())?;
    let scope = fp_scope_key(&keys.server_fingerprint);
    let (
        my_user_id,
        udp_session_id,
        udp_port,
        prekey_secrets,
        active_prekey,
        active_is_imported,
        imported_prekey_ids,
        prekey_grace_count,
        pinned_peers,
        verified_safety_peers,
        persisted_epoch_hashes,
        persisted_epoch_prev_hashes,
        persisted_edit_revisions,
        strict_ephemeral_fs,
    ) = match &first_reply {
        ControlServerFrame::AuthOk {
            user,
            token,
            udp_session_id,
            udp_port,
            ..
        } => {
            if let Some(ref store) = tofu_store {
                let st = Arc::clone(store);
                let addr_own = addr_str.to_string();
                let scope_own = scope.clone();
                let fp_val = keys.server_fingerprint;
                let uname = user.username.clone();
                let tok = token.clone();
                let id_clone = user_identity.clone();
                let reg_opt = register_info;
                let now_for_pk = now_unix_ms();
                let res = tokio::task::spawn_blocking(move || -> Result<_, String> {
                    let pk_state = if let Some((staged_uname, _is_register, _spk)) = reg_opt {
                        st.commit_staged_registration(
                            &addr_own,
                            &fp_val,
                            &staged_uname,
                            &uname,
                            &tok,
                            &id_clone,
                        )?
                    } else {
                        let st_pk = st.ensure_or_rotate_prekeys(
                            &addr_own,
                            server_fp.as_ref(),
                            &uname,
                            &id_clone,
                            now_for_pk,
                            false,
                        )?;
                        st.save_last_session(&addr_own, server_fp, &uname, &tok, &id_clone)?;
                        st_pk
                    };
                    let peers = st.load_all_pinned_peers(&scope_own)?;
                    let verified = st.load_verified_safety_peers(&scope_own, &peers)?;
                    let (ep_hashes, ep_prev_hashes) = st.load_epoch_chains(&scope_own)?;
                    let edit_revs = st.load_edit_revisions(&scope_own)?;
                    let strict_fs = st.get_strict_ephemeral_fs(&scope_own)?;
                    Ok((
                        pk_state,
                        peers,
                        verified,
                        ep_hashes,
                        ep_prev_hashes,
                        edit_revs,
                        strict_fs,
                    ))
                })
                .await
                .map_err(|e| format!("Store persist worker error: {e}"))??;
                (
                    user.id,
                    *udp_session_id,
                    *udp_port,
                    res.0.secrets,
                    Some(res.0.active_bundle),
                    res.0.active_is_imported,
                    res.0.imported_prekey_ids,
                    res.0.grace_count,
                    res.1,
                    res.2,
                    res.3,
                    res.4,
                    res.5,
                    res.6,
                )
            } else {
                let mut ephemeral_secrets = Vec::new();
                let mut active_spk = None;
                if let Some((_, _, Some(sec))) = register_info {
                    active_spk = Some(sec.sign_bundle(&user_identity));
                    ephemeral_secrets.push(sec);
                }
                (
                    user.id,
                    *udp_session_id,
                    *udp_port,
                    ephemeral_secrets,
                    active_spk,
                    false,
                    HashSet::new(),
                    0usize,
                    Vec::new(),
                    HashSet::new(),
                    Default::default(),
                    Default::default(),
                    Default::default(),
                    false,
                )
            }
        }
        ControlServerFrame::AuthError(err) => {
            if let (Some((reg_uname, true, _)), Some(store)) = (register_info, tofu_store.as_ref())
            {
                let st = Arc::clone(store);
                let fp_val = keys.server_fingerprint;
                let _ = tokio::task::spawn_blocking(move || {
                    st.discard_staged_registration(&fp_val, &reg_uname)
                })
                .await;
            }
            send_priority_and_wake(
                &event_tx,
                &wakeup,
                ClientEvent::Server(ControlServerFrame::AuthError(err.clone())),
            );
            return Err(ConnectError::AuthRejected(err.clone()));
        }
        other => {
            return Err(ConnectError::Other(format!(
                "Unexpected login response: {other:?}"
            )));
        }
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
            .map_err(|e| format!("Failed to bind client UDP socket: {e}"))?,
    );
    udp_sock
        .connect(udp_remote)
        .await
        .map_err(|e| format!("Failed to connect UDP to {udp_remote}: {e}"))?;

    let c2s_udp_sender = UdpVoiceSender::new(keys.c2s_udp_voice_cipher, UDP_DIR_C2S);
    let s2c_udp_receiver = UdpVoiceReceiver::new(keys.s2c_udp_voice_cipher, UDP_DIR_S2C);
    let voice_crypto = Arc::new(SharedVoiceCrypto::new(my_user_id, user_identity.clone())?);
    let ka_notify = Arc::new(Notify::new());

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<ControlClientFrame>(1024);
    let (upload_frame_tx, mut upload_rx) = mpsc::channel::<ControlClientFrame>(16);
    let (upload_job_tx, mut upload_job_rx) = mpsc::channel::<QueuedUploadJob>(16);
    let (voice_tx, voice_rx) = mpsc::channel::<VoicePayloadKind>(128);
    let upload_tracker = Arc::new(UploadSyncTracker::new());
    let last_rekey_sent = Arc::new(StdMutex::new(None));

    let abort_notify = Arc::new(Notify::new());

    // Serialize whole-file upload streaming cleanly through a single worker per session,
    // gating chunks on `AttachmentUploadReady` and aborting immediately on `AttachmentUploadFailed`.
    let worker_tracker = Arc::clone(&upload_tracker);
    let worker_event = event_tx.clone();
    let worker_wake = wakeup.clone();
    let worker_abort = Arc::clone(&abort_notify);
    let upload_worker_task = tokio::spawn(async move {
        loop {
            let job = tokio::select! {
                _ = worker_abort.notified() => break,
                maybe_job = upload_job_rx.recv() => match maybe_job {
                    Some(j) => j,
                    None => break,
                },
            };
            if worker_tracker.is_aborted(job.transfer_id) {
                continue;
            }
            let ready_rx = worker_tracker.register_waiter(job.transfer_id);
            if upload_frame_tx
                .send(ControlClientFrame::UploadAttachmentStart {
                    channel_id: job.channel_id,
                    transfer_id: job.transfer_id,
                    filename: job.filename,
                    mime: job.mime,
                    total_bytes: job.cipher_bytes.len() as u64,
                    expected_blake3: job.expected_blake3,
                })
                .await
                .is_err()
            {
                worker_tracker.clear_waiter(job.transfer_id);
                break;
            }
            let ready = match tokio::time::timeout(Duration::from_secs(10), ready_rx).await {
                Ok(Ok(ok)) => ok,
                Ok(Err(_)) => false,
                Err(_) => {
                    worker_tracker.clear_waiter(job.transfer_id);
                    let _ = worker_event
                        .send_data_bounded(
                            ClientEvent::Server(ControlServerFrame::AttachmentUploadFailed {
                                transfer_id: job.transfer_id,
                                reason: "Timed out waiting for server upload readiness.".into(),
                            }),
                            256,
                            &worker_wake,
                        )
                        .await;
                    continue;
                }
            };
            if !ready {
                worker_tracker.clear_waiter(job.transfer_id);
                continue;
            }
            let mut broken = false;
            for chunk in job.cipher_bytes.chunks(ATTACHMENT_CHUNK_SIZE) {
                if worker_tracker.is_aborted(job.transfer_id) {
                    break;
                }
                if upload_frame_tx
                    .send(ControlClientFrame::UploadAttachmentChunk {
                        transfer_id: job.transfer_id,
                        data: chunk.to_vec(),
                    })
                    .await
                    .is_err()
                {
                    broken = true;
                    break;
                }
            }
            if broken {
                break;
            }
        }
    });

    // Track last sent ping seq & last verified pong arrival time (heartbeat watchdog).
    let heartbeat = Arc::new(StdMutex::new((0u64, Instant::now(), Instant::now())));
    let disconnect_notified = Arc::new(AtomicBool::new(false));

    let tx_event = event_tx.clone();
    let tx_wake = wakeup.clone();
    let tx_hb = Arc::clone(&heartbeat);
    let tx_disc = Arc::clone(&disconnect_notified);
    let tx_abort = Arc::clone(&abort_notify);
    let tcp_tx_task = tokio::spawn(async move {
        let mut ping_seq: u64 = 1;
        let mut ticker = tokio::time::interval(Duration::from_secs(3));
        loop {
            tokio::select! {
                _ = tx_abort.notified() => break,
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break };
                    let is_rekey = matches!(cmd, ControlClientFrame::RekeyNotice);
                    if let Err(err) = tcp_tx.send(&cmd).await {
                        if !tx_disc.swap(true, Ordering::AcqRel) {
                            send_priority_and_wake(
                                &tx_event,
                                &tx_wake,
                                ClientEvent::Disconnected(format!("TCP write failed: {err}")),
                            );
                        }
                        tx_abort.notify_waiters();
                        break;
                    }
                    if is_rekey {
                        if let Err(err) = tcp_tx.ratchet() {
                            if !tx_disc.swap(true, Ordering::AcqRel) {
                                send_priority_and_wake(
                                    &tx_event,
                                    &tx_wake,
                                    ClientEvent::Disconnected(err.to_string()),
                                );
                            }
                            tx_abort.notify_waiters();
                            break;
                        }
                        send_lossy_and_wake(&tx_event, &tx_wake, ClientEvent::RekeyEpoch(tcp_tx.epoch()));
                    }
                }
                maybe_up = upload_rx.recv() => {
                    let Some(up) = maybe_up else { break };
                    if let Err(err) = tcp_tx.send(&up).await {
                        if !tx_disc.swap(true, Ordering::AcqRel) {
                            send_priority_and_wake(
                                &tx_event,
                                &tx_wake,
                                ClientEvent::Disconnected(format!("TCP upload write failed: {err}")),
                            );
                        }
                        tx_abort.notify_waiters();
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let stale = tx_hb
                        .lock()
                        .map(|g| g.2.elapsed() > Duration::from_secs(15))
                        .unwrap_or(false);
                    if stale {
                        if !tx_disc.swap(true, Ordering::AcqRel) {
                            send_priority_and_wake(
                                &tx_event,
                                &tx_wake,
                                ClientEvent::Disconnected(
                                    "Connection timed out: server missed 15s heartbeat.".into(),
                                ),
                            );
                        }
                        tx_abort.notify_waiters();
                        break;
                    }
                    let seq = ping_seq;
                    ping_seq += 1;
                    if let Ok(mut guard) = tx_hb.lock() {
                        guard.0 = seq;
                        guard.1 = Instant::now();
                    }
                    if let Err(err) = tcp_tx.send(&ControlClientFrame::Ping(seq)).await {
                        if !tx_disc.swap(true, Ordering::AcqRel) {
                            send_priority_and_wake(
                                &tx_event,
                                &tx_wake,
                                ClientEvent::Disconnected(format!("TCP ping write failed: {err}")),
                            );
                        }
                        tx_abort.notify_waiters();
                        break;
                    }
                }
            }
        }
    });

    let rx_event = event_tx.clone();
    let rx_wake = wakeup.clone();
    let rx_hb = Arc::clone(&heartbeat);
    let rx_upload_tracker = Arc::clone(&upload_tracker);
    let rx_disc = Arc::clone(&disconnect_notified);
    let rx_abort = Arc::clone(&abort_notify);
    let tcp_rx_task = tokio::spawn(async move {
        let idle_limit = Duration::from_secs(20);
        loop {
            let recv_res = tokio::select! {
                _ = rx_abort.notified() => break,
                r = tokio::time::timeout(idle_limit, tcp_rx.recv_raw()) => r,
            };
            let raw = match recv_res {
                Ok(Ok(r)) => r,
                Ok(Err(err)) => {
                    if !rx_disc.swap(true, Ordering::AcqRel) {
                        send_priority_and_wake(
                            &rx_event,
                            &rx_wake,
                            ClientEvent::Disconnected(err.to_string()),
                        );
                    }
                    rx_abort.notify_waiters();
                    break;
                }
                Err(_) => {
                    if !rx_disc.swap(true, Ordering::AcqRel) {
                        send_priority_and_wake(
                            &rx_event,
                            &rx_wake,
                            ClientEvent::Disconnected(
                                "TCP connection dropped silently (idle timeout).".into(),
                            ),
                        );
                    }
                    rx_abort.notify_waiters();
                    break;
                }
            };
            match decode_server_frame(&raw) {
                Ok(ControlServerFrame::Pong(seq)) => {
                    if let Ok(mut guard) = rx_hb.lock() {
                        guard.2 = Instant::now();
                        if guard.0 == seq {
                            let ms = guard.1.elapsed().as_millis() as u64;
                            drop(guard);
                            send_lossy_and_wake(&rx_event, &rx_wake, ClientEvent::LatencyMs(ms));
                        }
                    }
                }
                Ok(ControlServerFrame::RekeyAck) => {
                    if let Err(err) = tcp_rx.ratchet() {
                        if !rx_disc.swap(true, Ordering::AcqRel) {
                            send_priority_and_wake(
                                &rx_event,
                                &rx_wake,
                                ClientEvent::Disconnected(err.to_string()),
                            );
                        }
                        rx_abort.notify_waiters();
                        break;
                    }
                    send_lossy_and_wake(
                        &rx_event,
                        &rx_wake,
                        ClientEvent::RekeyEpoch(tcp_rx.epoch()),
                    );
                }
                Ok(ControlServerFrame::AuthOk { .. } | ControlServerFrame::AuthError(_)) => {
                    if !rx_disc.swap(true, Ordering::AcqRel) {
                        send_priority_and_wake(
                            &rx_event,
                            &rx_wake,
                            ClientEvent::Disconnected(
                                "Protocol error: unexpected post-auth authentication frame.".into(),
                            ),
                        );
                    }
                    rx_abort.notify_waiters();
                    break;
                }
                Ok(frame) => {
                    if let Ok(mut guard) = rx_hb.lock() {
                        guard.2 = Instant::now();
                    }
                    match &frame {
                        ControlServerFrame::AttachmentUploadReady { transfer_id } => {
                            rx_upload_tracker.signal_ready(*transfer_id);
                        }
                        ControlServerFrame::AttachmentUploadFailed { transfer_id, .. } => {
                            rx_upload_tracker.mark_failed(*transfer_id);
                        }
                        _ => {}
                    }
                    let is_kicked = matches!(frame, ControlServerFrame::Kicked(_));
                    if is_priority_server_frame(&frame) {
                        if is_kicked {
                            rx_disc.store(true, Ordering::Release);
                        }
                        send_priority_and_wake(&rx_event, &rx_wake, ClientEvent::Server(frame));
                        if is_kicked {
                            rx_abort.notify_waiters();
                            break;
                        }
                    } else {
                        let approx_bytes = raw.len().max(256);
                        let push_res = tokio::time::timeout(
                            CLIENT_EVENT_BACKPRESSURE_TIMEOUT,
                            rx_event.send_data_bounded(
                                ClientEvent::Server(frame),
                                approx_bytes,
                                &rx_wake,
                            ),
                        )
                        .await;
                        match push_res {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) => {
                                rx_abort.notify_waiters();
                                break;
                            }
                            Err(_) => {
                                if !rx_disc.swap(true, Ordering::AcqRel) {
                                    send_priority_and_wake(
                                        &rx_event,
                                        &rx_wake,
                                        ClientEvent::Disconnected(
                                            "Client event queue overflow / UI stalled for 10s."
                                                .into(),
                                        ),
                                    );
                                }
                                rx_abort.notify_waiters();
                                break;
                            }
                        }
                    }
                }
                Err(e) => {
                    if !rx_disc.swap(true, Ordering::AcqRel) {
                        send_priority_and_wake(
                            &rx_event,
                            &rx_wake,
                            ClientEvent::Disconnected(e.to_string()),
                        );
                    }
                    rx_abort.notify_waiters();
                    break;
                }
            }
        }
    });

    let mut handles = spawn_udp_voice_loops(
        udp_sock,
        c2s_udp_sender,
        s2c_udp_receiver,
        udp_session_id,
        Arc::clone(&voice_crypto),
        voice_rx,
        Arc::clone(&ka_notify),
        abort_notify,
        event_tx.clone(),
        wakeup.clone(),
    );
    handles.push(upload_worker_task);
    handles.push(tcp_tx_task);
    handles.push(tcp_rx_task);

    let tasks = Arc::new(SessionTaskGuard::new(handles));

    let conn = ClientConnection {
        cmd_tx: cmd_tx.clone(),
        upload_job_tx: upload_job_tx.clone(),
        voice_tx: voice_tx.clone(),
        voice_crypto: Arc::clone(&voice_crypto),
        ka_notify: Arc::clone(&ka_notify),
        last_rekey_sent: Arc::clone(&last_rekey_sent),
        server_fingerprint: keys.server_fingerprint,
        _tasks: Arc::clone(&tasks),
    };

    send_priority_and_wake(
        &event_tx,
        &wakeup,
        ClientEvent::SessionContext {
            identity: Box::new(user_identity),
            prekey_secrets,
            active_prekey,
            active_is_imported,
            imported_prekey_ids,
            prekey_grace_count,
            pinned_peers,
            verified_safety_peers,
            persisted_epoch_hashes,
            persisted_epoch_prev_hashes,
            persisted_edit_revisions,
            strict_ephemeral_fs,
            server_addr: addr_str.to_string(),
        },
    );
    send_priority_and_wake(
        &event_tx,
        &wakeup,
        ClientEvent::Connected(ClientConnection {
            cmd_tx,
            upload_job_tx,
            voice_tx,
            voice_crypto,
            ka_notify,
            last_rekey_sent,
            server_fingerprint: keys.server_fingerprint,
            _tasks: tasks,
        }),
    );
    send_priority_and_wake(&event_tx, &wakeup, ClientEvent::Server(first_reply));

    Ok(conn)
}
