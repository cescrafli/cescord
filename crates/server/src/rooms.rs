use crate::audit::{SecurityAuditLog, SecurityEventKind};
use crate::config::ServerLimits;
use crate::rate_limit::TokenBucket;
use crate::storage::ServerStorage;
use cescord_crypto::e2ee_voice::{UdpVoiceReceiver, UdpVoiceSender};
use cescord_crypto::identity::HybridServerIdentity;
use cescord_proto::{
    ChannelId, ChannelInfo, ControlServerFrame, Role, UserId, UserProfile, UserPublicBundle,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::Instant;
use tokio::sync::{Notify, RwLock, Semaphore, mpsc};

pub fn role_rank(role: Role) -> u8 {
    match role {
        Role::Owner => 3,
        Role::Moderator => 2,
        Role::Member => 1,
    }
}

/// RAII guard decrementing an IP's active connection counter on disconnect/drop.
pub struct IpConnectionGuard {
    active_ips: Arc<StdMutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for IpConnectionGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.active_ips.lock()
            && let Some(cnt) = map.get_mut(&self.ip)
        {
            if *cnt <= 1 {
                map.remove(&self.ip);
            } else {
                *cnt -= 1;
            }
        }
    }
}

/// Race-free client eviction permit: stores the sticky boolean before waking `Notify`,
/// so an eviction triggered while the client loop is outside `tokio::select!` is never lost.
pub struct ClientEvictSignal {
    evicted: AtomicBool,
    notify: Notify,
}

impl ClientEvictSignal {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            evicted: AtomicBool::new(false),
            notify: Notify::new(),
        })
    }

    pub fn trigger(&self) {
        self.evicted.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    pub fn is_evicted(&self) -> bool {
        self.evicted.load(Ordering::Acquire)
    }

    pub async fn notified(&self) {
        if self.is_evicted() {
            return;
        }
        let fut = self.notify.notified();
        if self.is_evicted() {
            return;
        }
        fut.await;
    }
}

pub const MAX_CONN_OUTBOUND_BYTES: usize = 4 * 1024 * 1024;

pub struct QueuedFrame {
    pub frame: ControlServerFrame,
    pub reserved_bytes: usize,
}

#[derive(Clone)]
pub struct OutboundTx {
    tx: mpsc::Sender<QueuedFrame>,
    queued_bytes: Arc<AtomicUsize>,
    evict: Arc<ClientEvictSignal>,
}

fn estimate_msg_bytes(msg: &cescord_proto::EncryptedChatMessage) -> usize {
    match &msg.payload {
        cescord_proto::MessageBody::E2ee(e) => 3584 + e.ciphertext.len(),
        cescord_proto::MessageBody::SystemNotice(s) => 160 + s.len(),
    }
}

fn estimate_server_frame_bytes(frame: &ControlServerFrame) -> usize {
    match frame {
        ControlServerFrame::AttachmentDownloadChunk { data, .. } => data.len() + 64,
        ControlServerFrame::AttachmentDownloadFailed { reason, .. }
        | ControlServerFrame::AttachmentUploadFailed { reason, .. } => 128 + reason.len(),
        ControlServerFrame::AuthOk { snapshot, .. } => {
            2048 + snapshot.channels.len() * 160
                + snapshot.users.len() * 192
                + snapshot.peer_bundles.len() * 3200
        }
        ControlServerFrame::MessageAdded(m) => 64 + estimate_msg_bytes(m),
        ControlServerFrame::MessageEdited { envelope, .. } => 3584 + envelope.ciphertext.len(),
        ControlServerFrame::GroupEpochConfirmed(s)
        | ControlServerFrame::EpochCollision {
            active_epoch: s, ..
        } => 256 + s.proposal.envelopes.len() * 1280,
        ControlServerFrame::ChannelEpochs { epochs, .. } => {
            128 + epochs
                .iter()
                .map(|s| 256 + s.proposal.envelopes.len() * 1280)
                .sum::<usize>()
        }
        ControlServerFrame::DmOpened {
            epochs, messages, ..
        }
        | ControlServerFrame::OlderMessages {
            epochs, messages, ..
        } => {
            256 + epochs
                .iter()
                .map(|s| 256 + s.proposal.envelopes.len() * 1280)
                .sum::<usize>()
                + messages.iter().map(estimate_msg_bytes).sum::<usize>()
        }
        _ => 512,
    }
}

impl OutboundTx {
    pub fn new(
        tx: mpsc::Sender<QueuedFrame>,
        queued_bytes: Arc<AtomicUsize>,
        evict: Arc<ClientEvictSignal>,
    ) -> Self {
        Self {
            tx,
            queued_bytes,
            evict,
        }
    }

    fn try_send_capped(
        &self,
        frame: ControlServerFrame,
        max_queued_bytes: usize,
    ) -> Result<(), Box<mpsc::error::TrySendError<ControlServerFrame>>> {
        let reserve = estimate_server_frame_bytes(&frame);
        let mut cur = self.queued_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(reserve);
            // Allow a lone oversized frame when queue is empty so a valid batch never deadlocks itself.
            if cur > 0 && next > max_queued_bytes {
                return Err(Box::new(mpsc::error::TrySendError::Full(frame)));
            }
            match self.queued_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        match self.tx.try_send(QueuedFrame {
            frame,
            reserved_bytes: reserve,
        }) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(q)) => {
                self.queued_bytes
                    .fetch_sub(q.reserved_bytes, Ordering::AcqRel);
                Err(Box::new(mpsc::error::TrySendError::Full(q.frame)))
            }
            Err(mpsc::error::TrySendError::Closed(q)) => {
                self.queued_bytes
                    .fetch_sub(q.reserved_bytes, Ordering::AcqRel);
                Err(Box::new(mpsc::error::TrySendError::Closed(q.frame)))
            }
        }
    }

    pub fn try_send(
        &self,
        frame: ControlServerFrame,
    ) -> Result<(), Box<mpsc::error::TrySendError<ControlServerFrame>>> {
        self.try_send_capped(frame, MAX_CONN_OUTBOUND_BYTES)
    }

    /// Streams bulk download chunks under a 2 MiB watermark (leaving 2 MiB headroom for live chat/ping)
    /// and backs off cleanly without evicting slow connections.
    pub async fn send_bulk(&self, mut frame: ControlServerFrame) -> Result<(), String> {
        let bulk_cap = MAX_CONN_OUTBOUND_BYTES / 2;
        for _ in 0..1200 {
            if self.evict.is_evicted() {
                return Err("Connection terminated.".into());
            }
            match self.try_send_capped(frame, bulk_cap) {
                Ok(()) => return Ok(()),
                Err(err) => match *err {
                    mpsc::error::TrySendError::Closed(_) => {
                        return Err("Client outbound channel closed.".into());
                    }
                    mpsc::error::TrySendError::Full(f) => {
                        frame = f;
                        tokio::select! {
                            _ = self.evict.notified() => return Err("Connection evicted.".into()),
                            _ = tokio::time::sleep(std::time::Duration::from_millis(25)) => {}
                        }
                    }
                },
            }
        }
        Err("Download cancelled after 30s slow-connection queue timeout.".into())
    }

    pub async fn send_non_evicting(&self, mut frame: ControlServerFrame) -> Result<(), String> {
        for _ in 0..20 {
            if self.evict.is_evicted() {
                return Err("Connection terminated.".into());
            }
            match self.try_send(frame) {
                Ok(()) => return Ok(()),
                Err(err) => match *err {
                    mpsc::error::TrySendError::Closed(_) => {
                        return Err("Client outbound channel closed.".into());
                    }
                    mpsc::error::TrySendError::Full(f) => {
                        frame = f;
                        tokio::select! {
                            _ = self.evict.notified() => return Err("Connection evicted.".into()),
                            _ = tokio::time::sleep(std::time::Duration::from_millis(25)) => {}
                        }
                    }
                },
            }
        }
        Err("Client outbound queue full while sending non-fatal notice.".into())
    }

    pub async fn send(&self, mut frame: ControlServerFrame) -> Result<(), String> {
        for _ in 0..80 {
            if self.evict.is_evicted() {
                return Err("Connection terminated.".into());
            }
            match self.try_send(frame) {
                Ok(()) => return Ok(()),
                Err(err) => match *err {
                    mpsc::error::TrySendError::Closed(_) => {
                        return Err("Client outbound channel closed.".into());
                    }
                    mpsc::error::TrySendError::Full(f) => {
                        frame = f;
                        tokio::select! {
                            _ = self.evict.notified() => return Err("Connection evicted.".into()),
                            _ = tokio::time::sleep(std::time::Duration::from_millis(25)) => {}
                        }
                    }
                },
            }
        }
        self.evict.trigger();
        Err("Client outbound queue exceeded 4 MiB limit (slow consumer).".into())
    }
}

pub struct ConnectedClient {
    pub profile: UserProfile,
    pub tx: OutboundTx,
    pub evict: Arc<ClientEvictSignal>,
    pub slow_strikes: AtomicU8,
}

pub struct UdpPeerState {
    pub user_id: UserId,
    voice_channel_raw: AtomicU64,
    pub deafened: AtomicBool,
    pub peer_addr: StdRwLock<Option<SocketAddr>>,
    last_seen: StdMutex<Instant>,
    pub rx_cipher: StdMutex<UdpVoiceReceiver>,
    pub tx_cipher: StdMutex<UdpVoiceSender>,
    pub limiter: StdMutex<TokenBucket>,
}

impl UdpPeerState {
    pub fn new(
        user_id: UserId,
        rx_cipher: UdpVoiceReceiver,
        tx_cipher: UdpVoiceSender,
    ) -> Arc<Self> {
        Arc::new(Self {
            user_id,
            voice_channel_raw: AtomicU64::new(0),
            deafened: AtomicBool::new(false),
            peer_addr: StdRwLock::new(None),
            last_seen: StdMutex::new(Instant::now()),
            rx_cipher: StdMutex::new(rx_cipher),
            tx_cipher: StdMutex::new(tx_cipher),
            limiter: StdMutex::new(TokenBucket::new(150.0)),
        })
    }

    pub fn voice_channel(&self) -> Option<ChannelId> {
        let raw = self.voice_channel_raw.load(Ordering::Acquire);
        (raw != 0).then_some(raw)
    }

    pub fn set_voice_channel(&self, channel_id: Option<ChannelId>) {
        self.voice_channel_raw
            .store(channel_id.unwrap_or(0), Ordering::Release);
    }

    pub fn touch(&self, addr: SocketAddr) {
        if let Ok(mut guard) = self.peer_addr.write() {
            *guard = Some(addr);
        }
        if let Ok(mut ts) = self.last_seen.lock() {
            *ts = Instant::now();
        }
    }

    pub fn expire_if_stale(&self, now: Instant, stale_dur: std::time::Duration) {
        let is_stale = self
            .last_seen
            .lock()
            .map(|ts| now.saturating_duration_since(*ts) > stale_dur)
            .unwrap_or(false);
        if is_stale && let Ok(mut guard) = self.peer_addr.write() {
            *guard = None;
        }
    }
}

pub struct SharedState {
    pub storage: ServerStorage,
    pub identity: HybridServerIdentity,
    pub udp_port: u16,
    pub limits: ServerLimits,
    pub allow_open_registration: bool,
    pub global_upload_bytes_inflight: Arc<AtomicUsize>,
    pub active_ips: Arc<StdMutex<HashMap<IpAddr, usize>>>,
    pub connection_semaphore: Arc<Semaphore>,
    pub argon2_semaphore: Arc<Semaphore>,
    pub handshake_semaphore: Arc<Semaphore>,
    pub audit: SecurityAuditLog,
    pub clients: RwLock<HashMap<u64, ConnectedClient>>,
    pub udp_peers: RwLock<HashMap<u64, Arc<UdpPeerState>>>,
    pub udp_rooms: RwLock<HashMap<ChannelId, Vec<u64>>>,
}

impl SharedState {
    pub fn try_acquire_ip_slot(&self, ip: IpAddr) -> Option<IpConnectionGuard> {
        let cap = self.limits.max_connections_per_ip.max(1);
        let mut map = self.active_ips.lock().ok()?;
        let cnt = map.entry(ip).or_insert(0);
        if *cnt >= cap {
            return None;
        }
        *cnt += 1;
        Some(IpConnectionGuard {
            active_ips: Arc::clone(&self.active_ips),
            ip,
        })
    }

    pub async fn set_peer_voice_channel(
        &self,
        sess_id: u64,
        peer: &Arc<UdpPeerState>,
        next_ch: Option<ChannelId>,
    ) {
        let prev_ch = peer.voice_channel();
        if prev_ch == next_ch {
            return;
        }
        let mut rooms = self.udp_rooms.write().await;
        peer.set_voice_channel(next_ch);
        if let Some(old_cid) = prev_ch
            && let Some(list) = rooms.get_mut(&old_cid)
        {
            list.retain(|&id| id != sess_id);
            if list.is_empty() {
                rooms.remove(&old_cid);
            }
        }
        if let Some(new_cid) = next_ch {
            let list = rooms.entry(new_cid).or_default();
            if !list.contains(&sess_id) {
                list.push(sess_id);
            }
        }
    }

    pub async fn remove_udp_peer(&self, sess_id: u64) {
        let removed = self.udp_peers.write().await.remove(&sess_id);
        if let Some(peer) = removed
            && let Some(cid) = peer.voice_channel()
        {
            let mut rooms = self.udp_rooms.write().await;
            peer.set_voice_channel(None);
            if let Some(list) = rooms.get_mut(&cid) {
                list.retain(|&id| id != sess_id);
                if list.is_empty() {
                    rooms.remove(&cid);
                }
            }
        }
    }

    pub async fn active_client_count(&self) -> usize {
        self.clients.read().await.len()
    }

    /// Deterministically merges active sessions for a user (highest `conn_id` wins status/presence;
    /// highest `conn_id` currently in voice wins voice flags) so multi-session state never flickers.
    fn overlay_live_sessions(user: &mut UserProfile, clients: &HashMap<u64, ConnectedClient>) {
        let mut newest_conn: Option<(u64, &ConnectedClient)> = None;
        let mut newest_voice: Option<(u64, &ConnectedClient)> = None;
        for (&cid, c) in clients {
            if c.profile.id != user.id {
                continue;
            }
            if newest_conn.is_none_or(|(best_id, _)| cid > best_id) {
                newest_conn = Some((cid, c));
            }
            if c.profile.voice_channel.is_some()
                && newest_voice.is_none_or(|(best_id, _)| cid > best_id)
            {
                newest_voice = Some((cid, c));
            }
        }
        if let Some((_, conn)) = newest_conn {
            user.online = true;
            user.role = conn.profile.role;
            user.status_line = conn.profile.status_line.clone();
            user.presence = conn.profile.presence;
            if let Some((_, vconn)) = newest_voice {
                user.voice_channel = vconn.profile.voice_channel;
                user.muted = vconn.profile.muted;
                user.deafened = vconn.profile.deafened;
            } else {
                user.voice_channel = None;
                user.muted = conn.profile.muted;
                user.deafened = conn.profile.deafened;
            }
        }
    }

    pub async fn live_user_list(self: &Arc<Self>) -> Vec<UserProfile> {
        let st = Arc::clone(self);
        let mut base = tokio::task::spawn_blocking(move || st.storage.users().list_all_users())
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        let clients = self.clients.read().await;
        for user in &mut base {
            Self::overlay_live_sessions(user, &clients);
        }
        base
    }

    pub async fn live_user_profile(self: &Arc<Self>, user_id: UserId) -> Option<UserProfile> {
        let st = Arc::clone(self);
        let mut profile =
            tokio::task::spawn_blocking(move || st.storage.users().get_user_profile(user_id))
                .await
                .ok()?
                .ok()??;
        let clients = self.clients.read().await;
        Self::overlay_live_sessions(&mut profile, &clients);
        Some(profile)
    }

    pub async fn all_bundles(self: &Arc<Self>) -> Vec<UserPublicBundle> {
        let st = Arc::clone(self);
        tokio::task::spawn_blocking(move || st.storage.users().list_all_bundles())
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default()
    }

    async fn record_delivery_health(
        &self,
        frame: ControlServerFrame,
        pred: impl Fn(&ConnectedClient) -> bool,
    ) {
        let mut evicted_ids = Vec::new();
        {
            let clients = self.clients.read().await;
            for (&cid, c) in clients.iter() {
                if !pred(c) {
                    continue;
                }
                match c.tx.try_send(frame.clone()) {
                    Ok(()) => {
                        c.slow_strikes.store(0, Ordering::Relaxed);
                    }
                    Err(err) => match *err {
                        mpsc::error::TrySendError::Full(_) => {
                            let mut cur = c.slow_strikes.load(Ordering::Relaxed);
                            let next = loop {
                                let n = cur.saturating_add(1);
                                match c.slow_strikes.compare_exchange_weak(
                                    cur,
                                    n,
                                    Ordering::Relaxed,
                                    Ordering::Relaxed,
                                ) {
                                    Ok(_) => break n,
                                    Err(actual) => cur = actual,
                                }
                            };
                            if next >= self.limits.slow_consumer_drop_strikes {
                                evicted_ids.push((cid, c.profile.id, Arc::clone(&c.evict)));
                            }
                        }
                        mpsc::error::TrySendError::Closed(_) => {}
                    },
                }
            }
        }
        for (_cid, uid, evict) in evicted_ids {
            self.audit.record(
                SecurityEventKind::SlowConsumerEvicted,
                format!("Evicted chronic slow consumer UID {uid}"),
            );
            evict.trigger();
        }
    }

    pub async fn broadcast(&self, frame: ControlServerFrame) {
        self.record_delivery_health(frame, |_| true).await;
    }

    pub async fn broadcast_for_channel(&self, channel: &ChannelInfo, frame: ControlServerFrame) {
        self.record_delivery_health(frame, |c| channel.allows_user(c.profile.id))
            .await;
    }

    pub async fn send_to_user(&self, user_id: UserId, frame: ControlServerFrame) {
        self.record_delivery_health(frame, |c| c.profile.id == user_id)
            .await;
    }

    pub async fn broadcast_to_moderators(&self, frame: ControlServerFrame) {
        self.record_delivery_health(frame, |c| c.profile.role.can_moderate_messages())
            .await;
    }

    /// Broadcasts only a single ~100-byte `PresenceDelta` instead of O(N^2) PQC key bundles.
    pub async fn broadcast_presence_delta(self: &Arc<Self>, user_id: UserId) {
        if let Some(user) = self.live_user_profile(user_id).await {
            self.broadcast(ControlServerFrame::PresenceDelta { user })
                .await;
        }
    }

    /// Atomically evicts users from a deleted voice channel while holding `udp_rooms` write lock
    /// so concurrent `JoinVoice` cannot insert a zombie peer into the removed room.
    pub async fn evict_users_from_deleted_voice_channel(self: &Arc<Self>, channel_id: ChannelId) {
        let mut affected_users = Vec::new();
        {
            let mut rooms = self.udp_rooms.write().await;
            let evicted_sids = rooms.remove(&channel_id).unwrap_or_default();
            if !evicted_sids.is_empty() {
                let peers = self.udp_peers.read().await;
                for sid in evicted_sids {
                    if let Some(p) = peers.get(&sid) {
                        p.set_voice_channel(None);
                    }
                }
            }
            let peers = self.udp_peers.read().await;
            for p in peers.values() {
                if p.voice_channel() == Some(channel_id) {
                    p.set_voice_channel(None);
                }
            }
            let mut clients = self.clients.write().await;
            for c in clients.values_mut() {
                if c.profile.voice_channel == Some(channel_id) {
                    c.profile.voice_channel = None;
                    if !affected_users.contains(&c.profile.id) {
                        affected_users.push(c.profile.id);
                    }
                }
            }
        }
        for uid in affected_users {
            self.broadcast_presence_delta(uid).await;
        }
    }

    pub async fn kick_and_ban_user(
        self: &Arc<Self>,
        target_user_id: UserId,
        actor_name: &str,
        reason: &str,
    ) {
        let st = Arc::clone(self);
        let actor_owned = actor_name.to_string();
        let reason_owned = reason.to_string();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = st
                .storage
                .users()
                .ban_user(target_user_id, &actor_owned, &reason_owned);
            let _ = st.storage.users().revoke_user_sessions(target_user_id);
        })
        .await;

        self.audit.record(
            SecurityEventKind::UserKicked,
            format!("UID {target_user_id} kicked & banned by {actor_name}: {reason}"),
        );
        let kicked_msg = format!("You were kicked and banned by {actor_name}: {reason}");
        let victim_handles: Vec<(OutboundTx, Arc<ClientEvictSignal>)> = {
            let mut clients = self.clients.write().await;
            let keys: Vec<u64> = clients
                .iter()
                .filter(|(_, c)| c.profile.id == target_user_id)
                .map(|(k, _)| *k)
                .collect();
            let mut handles = Vec::new();
            for k in keys {
                if let Some(c) = clients.remove(&k) {
                    handles.push((c.tx, c.evict));
                }
            }
            handles
        };

        let removed_sessions: Vec<(u64, Option<ChannelId>)> = {
            let mut peers = self.udp_peers.write().await;
            let sids: Vec<u64> = peers
                .iter()
                .filter(|(_, p)| p.user_id == target_user_id)
                .map(|(&sid, _)| sid)
                .collect();
            sids.into_iter()
                .filter_map(|sid| {
                    let p = peers.remove(&sid)?;
                    let cid = p.voice_channel();
                    p.set_voice_channel(None);
                    Some((sid, cid))
                })
                .collect()
        };
        if !removed_sessions.is_empty() {
            let mut rooms = self.udp_rooms.write().await;
            for (sid, cid_opt) in removed_sessions {
                if let Some(cid) = cid_opt
                    && let Some(list) = rooms.get_mut(&cid)
                {
                    list.retain(|&id| id != sid);
                    if list.is_empty() {
                        rooms.remove(&cid);
                    }
                }
            }
        }

        // Never `.await` on victim channel: a stalled victim socket must never block a moderator.
        for (tx, evict) in victim_handles {
            let _ = tx.try_send(ControlServerFrame::Kicked(kicked_msg.clone()));
            evict.trigger();
        }

        self.broadcast(ControlServerFrame::MemberKicked {
            user_id: target_user_id,
            reason: reason.to_string(),
        })
        .await;
        self.broadcast_presence_delta(target_user_id).await;
    }
}
