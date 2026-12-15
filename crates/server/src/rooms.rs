use crate::audit::{SecurityAuditLog, SecurityEventKind};
use crate::config::ServerLimits;
use crate::rate_limit::TokenBucket;
use crate::storage::ServerStorage;
use cescord_crypto::e2ee_voice::UdpVoiceCipher;
use cescord_crypto::identity::HybridServerIdentity;
use cescord_proto::{
    ChannelId, ChannelInfo, ControlServerFrame, UserId, UserProfile, UserPublicBundle,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Instant;
use tokio::sync::{Mutex, Notify, RwLock, Semaphore, mpsc};

type BroadcastTarget = (
    u64,
    UserId,
    mpsc::Sender<ControlServerFrame>,
    Arc<Notify>,
    u8,
);

pub struct ConnectedClient {
    pub profile: UserProfile,
    pub tx: mpsc::Sender<ControlServerFrame>,
    pub kick_notify: Arc<Notify>,
    pub slow_strikes: AtomicU8,
}

pub struct UdpPeerState {
    pub user_id: UserId,
    pub voice_channel: Option<ChannelId>,
    pub deafened: bool,
    pub peer_addr: Option<SocketAddr>,
    pub last_seen: Instant,
    pub cipher: UdpVoiceCipher,
    pub limiter: TokenBucket,
}

pub struct SharedState {
    pub storage: ServerStorage,
    pub identity: HybridServerIdentity,
    pub udp_port: u16,
    pub limits: ServerLimits,
    pub argon2_semaphore: Arc<Semaphore>,
    pub audit: SecurityAuditLog,
    pub clients: RwLock<HashMap<u64, ConnectedClient>>,
    pub udp_peers: Mutex<HashMap<u64, UdpPeerState>>,
}

impl SharedState {
    pub async fn active_client_count(&self) -> usize {
        self.clients.read().await.len()
    }

    pub async fn live_user_list(&self) -> Vec<UserProfile> {
        let mut base = self.storage.users().list_all_users().unwrap_or_default();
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

    pub async fn all_bundles(&self) -> Vec<UserPublicBundle> {
        self.storage.users().list_all_bundles().unwrap_or_default()
    }

    fn dispatch_to_targets(&self, targets: Vec<BroadcastTarget>, frame: ControlServerFrame) {
        let max_strikes = self.limits.slow_consumer_drop_strikes;
        for (_conn_id, uid, tx, kick_notify, prev_strikes) in targets {
            match tx.try_send(frame.clone()) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    if prev_strikes.saturating_add(1) >= max_strikes {
                        self.audit.record(
                            SecurityEventKind::SlowConsumerEvicted,
                            format!("Evicted slow consumer UID {uid}"),
                        );
                        kick_notify.notify_waiters();
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
    }

    async fn collect_targets<F>(
        &self,
        pred: F,
    ) -> Vec<(
        u64,
        UserId,
        mpsc::Sender<ControlServerFrame>,
        Arc<Notify>,
        u8,
    )>
    where
        F: Fn(&ConnectedClient) -> bool,
    {
        let clients = self.clients.read().await;
        clients
            .iter()
            .filter(|(_, c)| pred(c))
            .map(|(cid, c)| {
                let strikes = c.slow_strikes.load(Ordering::Relaxed);
                (
                    *cid,
                    c.profile.id,
                    c.tx.clone(),
                    Arc::clone(&c.kick_notify),
                    strikes,
                )
            })
            .collect()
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
                        let s = c.slow_strikes.fetch_add(1, Ordering::Relaxed) + 1;
                        if s >= self.limits.slow_consumer_drop_strikes {
                            evicted_ids.push((cid, c.profile.id, Arc::clone(&c.kick_notify)));
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                }
            }
        }
        for (_cid, uid, notify) in evicted_ids {
            self.audit.record(
                SecurityEventKind::SlowConsumerEvicted,
                format!("Evicted chronic slow consumer UID {uid}"),
            );
            notify.notify_waiters();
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
        let targets = self.collect_targets(|c| c.profile.id == user_id).await;
        self.dispatch_to_targets(targets, frame);
    }

    pub async fn broadcast_presence(&self) {
        let users = self.live_user_list().await;
        let peer_bundles = self.all_bundles().await;
        self.broadcast(ControlServerFrame::PresenceUpdated {
            users,
            peer_bundles,
        })
        .await;
    }

    pub async fn kick_user(&self, target_user_id: UserId, actor_name: &str, reason: &str) {
        let _ = self.storage.users().revoke_user_sessions(target_user_id);
        self.audit.record(
            SecurityEventKind::UserKicked,
            format!("UID {target_user_id} kicked by {actor_name}: {reason}"),
        );
        let kicked_msg = format!("Anda di-kick oleh {actor_name}: {reason}");
        let victim_handles: Vec<(mpsc::Sender<ControlServerFrame>, Arc<Notify>)> = {
            let mut clients = self.clients.write().await;
            let keys: Vec<u64> = clients
                .iter()
                .filter(|(_, c)| c.profile.id == target_user_id)
                .map(|(k, _)| *k)
                .collect();
            let mut handles = Vec::new();
            for k in keys {
                if let Some(c) = clients.remove(&k) {
                    handles.push((c.tx, c.kick_notify));
                }
            }
            handles
        };

        {
            let mut peers = self.udp_peers.lock().await;
            peers.retain(|_, p| p.user_id != target_user_id);
        }

        for (tx, notify) in victim_handles {
            let _ = tx
                .send(ControlServerFrame::Kicked(kicked_msg.clone()))
                .await;
            notify.notify_waiters();
        }

        self.broadcast(ControlServerFrame::MemberKicked {
            user_id: target_user_id,
            reason: reason.to_string(),
        })
        .await;
        self.broadcast_presence().await;
    }
}
