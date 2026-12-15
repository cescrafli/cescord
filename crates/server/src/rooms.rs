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
use tokio::sync::{Mutex, Notify, RwLock, mpsc};

pub struct ConnectedClient {
    pub profile: UserProfile,
    pub tx: mpsc::Sender<ControlServerFrame>,
    pub kick_notify: Arc<Notify>,
}

pub struct UdpPeerState {
    pub user_id: UserId,
    pub voice_channel: Option<ChannelId>,
    pub deafened: bool,
    pub peer_addr: Option<SocketAddr>,
    pub cipher: UdpVoiceCipher,
    pub limiter: TokenBucket,
}

pub struct SharedState {
    pub storage: ServerStorage,
    pub identity: HybridServerIdentity,
    pub udp_port: u16,
    pub clients: RwLock<HashMap<u64, ConnectedClient>>,
    pub udp_peers: Mutex<HashMap<u64, UdpPeerState>>,
}

impl SharedState {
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

    pub async fn broadcast(&self, frame: ControlServerFrame) {
        let targets: Vec<mpsc::Sender<ControlServerFrame>> = {
            let clients = self.clients.read().await;
            clients.values().map(|c| c.tx.clone()).collect()
        };
        for tx in targets {
            let _ = tx.try_send(frame.clone());
        }
    }

    /// Routes channel updates only to allowed DM participants, or all members for guild channels.
    pub async fn broadcast_for_channel(&self, channel: &ChannelInfo, frame: ControlServerFrame) {
        let targets: Vec<mpsc::Sender<ControlServerFrame>> = {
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

    pub async fn send_to_user(&self, user_id: UserId, frame: ControlServerFrame) {
        let targets: Vec<mpsc::Sender<ControlServerFrame>> = {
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

    pub async fn broadcast_presence(&self) {
        let users = self.live_user_list().await;
        let peer_bundles = self.all_bundles().await;
        self.broadcast(ControlServerFrame::PresenceUpdated {
            users,
            peer_bundles,
        })
        .await;
    }

    /// Forcefully disconnects all TCP & UDP sessions belonging to `target_user_id`
    /// and notifies remaining members so group epoch keys rotate immediately.
    pub async fn kick_user(&self, target_user_id: UserId, actor_name: &str, reason: &str) {
        let _ = self.storage.users().revoke_user_sessions(target_user_id);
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
            let _ = tx.send(ControlServerFrame::Kicked(kicked_msg.clone())).await;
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
