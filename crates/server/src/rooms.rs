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
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::Instant;
use tokio::sync::{Notify, RwLock, Semaphore, mpsc};

pub fn role_rank(role: Role) -> u8 {
    match role {
        Role::KetuaTongkrongan => 3,
        Role::Hansip => 2,
        Role::Warga => 1,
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

pub struct ConnectedClient {
    pub profile: UserProfile,
    pub tx: mpsc::Sender<ControlServerFrame>,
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
    pub connection_semaphore: Arc<Semaphore>,
    pub argon2_semaphore: Arc<Semaphore>,
    pub audit: SecurityAuditLog,
    pub clients: RwLock<HashMap<u64, ConnectedClient>>,
    pub udp_peers: RwLock<HashMap<u64, Arc<UdpPeerState>>>,
}

impl SharedState {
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
                    Err(mpsc::error::TrySendError::Full(_)) => {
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
                    Err(mpsc::error::TrySendError::Closed(_)) => {}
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

    /// Broadcasts only a single ~100-byte `PresenceDelta` instead of O(N^2) PQC key bundles.
    pub async fn broadcast_presence_delta(self: &Arc<Self>, user_id: UserId) {
        if let Some(user) = self.live_user_profile(user_id).await {
            self.broadcast(ControlServerFrame::PresenceDelta { user })
                .await;
        }
    }

    pub async fn evict_users_from_deleted_voice_channel(self: &Arc<Self>, channel_id: ChannelId) {
        let mut affected_users = Vec::new();
        {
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
        {
            let peers = self.udp_peers.read().await;
            for p in peers.values() {
                if p.voice_channel() == Some(channel_id) {
                    p.set_voice_channel(None);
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
        let kicked_msg = format!("Anda dikeluarkan & diblokir oleh {actor_name}: {reason}");
        let victim_handles: Vec<(mpsc::Sender<ControlServerFrame>, Arc<ClientEvictSignal>)> = {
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

        {
            let mut peers = self.udp_peers.write().await;
            peers.retain(|_, p| p.user_id != target_user_id);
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
