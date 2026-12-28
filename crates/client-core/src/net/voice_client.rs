use crate::audio::{DecodedVoiceEvent, VoiceAudioSink};
use crate::net::ClientEvent;
use crate::{WakeupSlot, notify_wakeup_slot};
use cescord_crypto::auth::random_bytes;
use cescord_crypto::e2ee_voice::{
    UdpVoiceReceiver, UdpVoiceSender, open_voice_e2ee_stateless, seal_voice_e2ee,
};
use cescord_crypto::group_keys::{ReplayMap, VoiceEpochKey, check_replay_map, commit_replay_map};
use cescord_crypto::identity::HybridUserIdentity;
use cescord_proto::codec::{decode_voice_wire, encode_bounded};
use cescord_proto::{
    ChannelId, EpochId, MAX_UDP_PACKET_LEN, UdpVoiceWire, UserId, VoicePayloadKind,
};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

const UDP_WIRE_OVERHEAD_BYTES: usize = 32;
const PEER_SIG_BUCKET_CAP: f64 = 120.0;
const PEER_SIG_REFILL_PER_SEC: f64 = 120.0;

/// Client-side separated UDP voice E2EE state enforcing unique `sender_instance_id`,
/// directional UDP ciphers, sender Ed25519 signature verification, bounded replay maps,
/// and monotonic post-kick epoch floors.
pub struct SharedVoiceCrypto {
    my_user_id: UserId,
    sender_identity: HybridUserIdentity,
    sender_instance_id: u64,
    active_target: StdRwLock<(ChannelId, EpochId)>,
    keys: StdRwLock<HashMap<(ChannelId, EpochId), VoiceEpochKey>>,
    peer_ed25519_keys: StdRwLock<HashMap<UserId, [u8; 32]>>,
    min_live_epoch: StdRwLock<HashMap<ChannelId, EpochId>>,
    tx_seq: StdMutex<HashMap<(ChannelId, EpochId), u64>>,
    rx_replay: StdMutex<ReplayMap>,
    peer_verify_buckets: StdMutex<HashMap<UserId, (f64, Instant)>>,
    audio_sink: StdRwLock<Option<VoiceAudioSink>>,
}

impl SharedVoiceCrypto {
    pub fn new(my_user_id: UserId, sender_identity: HybridUserIdentity) -> Result<Self, String> {
        let sender_instance_id =
            u64::from_le_bytes(random_bytes::<8>().map_err(|e| e.to_string())?);
        Ok(Self {
            my_user_id,
            sender_identity,
            sender_instance_id,
            active_target: StdRwLock::new((0, 0)),
            keys: StdRwLock::new(HashMap::new()),
            peer_ed25519_keys: StdRwLock::new(HashMap::new()),
            min_live_epoch: StdRwLock::new(HashMap::new()),
            tx_seq: StdMutex::new(HashMap::new()),
            rx_replay: StdMutex::new(HashMap::new()),
            peer_verify_buckets: StdMutex::new(HashMap::new()),
            audio_sink: StdRwLock::new(None),
        })
    }

    pub fn set_audio_sink(&self, sink: Option<VoiceAudioSink>) {
        if let Ok(mut guard) = self.audio_sink.write() {
            *guard = sink;
        }
    }

    fn deliver_or_return(&self, payload: DecodedVoiceEvent) -> Option<DecodedVoiceEvent> {
        let sink = self.audio_sink.read().ok().and_then(|g| g.clone());
        if let Some(s) = sink {
            s.push(payload);
            None
        } else {
            Some(payload)
        }
    }

    pub fn set_peer_ed25519_key(&self, user_id: UserId, ed25519_vk: [u8; 32]) {
        if let Ok(mut guard) = self.peer_ed25519_keys.write() {
            guard.insert(user_id, ed25519_vk);
        }
    }

    pub fn remove_peer_key(&self, user_id: UserId) {
        if let Ok(mut guard) = self.peer_ed25519_keys.write() {
            guard.remove(&user_id);
        }
        if let Ok(mut replay) = self.rx_replay.lock() {
            replay.retain(|&(_, _, uid, _), _| uid != user_id);
        }
        if let Ok(mut buckets) = self.peer_verify_buckets.lock() {
            buckets.remove(&user_id);
        }
    }

    pub fn raise_min_live_epoch(&self, channel_id: ChannelId, min_epoch: EpochId) {
        if let Ok(mut guard) = self.min_live_epoch.write() {
            let entry = guard.entry(channel_id).or_insert(0);
            *entry = (*entry).max(min_epoch);
        }
        if let Ok(mut replay) = self.rx_replay.lock() {
            replay.retain(|&(cid, ep, _, _), _| cid != channel_id || ep >= min_epoch);
        }
        if let Ok(mut seqs) = self.tx_seq.lock() {
            seqs.retain(|&(cid, ep), _| cid != channel_id || ep >= min_epoch);
        }
        if let Ok(mut guard) = self.keys.write() {
            guard.retain(|&(cid, ep), _| cid != channel_id || ep >= min_epoch);
        }
    }

    pub fn install_voice_key(&self, key: VoiceEpochKey) {
        let cid = key.channel_id;
        let ep = key.epoch;
        if !self.is_epoch_allowed_live(cid, ep) {
            return;
        }
        {
            let Ok(mut target) = self.active_target.write() else {
                return;
            };
            if target.0 == cid && ep > target.1 {
                target.1 = ep;
            }
        }
        // Always prune historical voice keys per channel (keeping only highest + previous epoch),
        // even when the user is not currently connected to that channel.
        let max_ep = {
            let Ok(mut guard) = self.keys.write() else {
                return;
            };
            guard.insert((cid, ep), key);
            let max_for_ch = guard
                .keys()
                .filter(|&&(k_cid, _)| k_cid == cid)
                .map(|&(_, k_ep)| k_ep)
                .max()
                .unwrap_or(ep);
            let floor = max_for_ch.saturating_sub(1);
            guard.retain(|&(k_cid, k_ep), _| k_cid != cid || k_ep >= floor);
            max_for_ch
        };
        let floor = max_ep.saturating_sub(1);
        if let Ok(mut replay) = self.rx_replay.lock() {
            replay.retain(|&(r_cid, r_ep, _, _), _| r_cid != cid || r_ep >= floor);
        }
    }

    pub fn set_active_voice_channel(&self, channel_id: ChannelId, epoch: EpochId) {
        if let Ok(mut target) = self.active_target.write() {
            *target = (channel_id, epoch);
        }
    }

    pub fn active_channel(&self) -> ChannelId {
        self.active_target.read().map(|t| t.0).unwrap_or(0)
    }

    pub fn clear_active_channel(&self) {
        if let Ok(mut target) = self.active_target.write() {
            *target = (0, 0);
        }
    }

    pub fn purge_cached_keys_except_active(&self) {
        let (ch, ep) = self.active_target.read().map(|t| *t).unwrap_or((0, 0));
        if let Ok(mut guard) = self.keys.write() {
            if ch != 0 && ep != 0 {
                guard.retain(|&(k_ch, k_ep), _| k_ch == ch && k_ep == ep);
            } else {
                guard.clear();
            }
        }
    }

    fn is_epoch_allowed_live(&self, channel_id: ChannelId, epoch: EpochId) -> bool {
        self.min_live_epoch
            .read()
            .ok()
            .and_then(|m| m.get(&channel_id).copied())
            .is_none_or(|min_ep| epoch >= min_ep)
    }

    fn allow_peer_verify(&self, user_id: UserId) -> bool {
        let Ok(mut map) = self.peer_verify_buckets.lock() else {
            return false;
        };
        let now = Instant::now();
        let (tokens, last) = map.entry(user_id).or_insert((PEER_SIG_BUCKET_CAP, now));
        let elapsed = now.duration_since(*last).as_secs_f64();
        *last = now;
        *tokens = (*tokens + elapsed * PEER_SIG_REFILL_PER_SEC).min(PEER_SIG_BUCKET_CAP);
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn seal_outgoing(&self, kind: &VoicePayloadKind) -> Option<UdpVoiceWire> {
        let (ch, ep) = self.active_target.read().ok().map(|t| *t)?;
        if ch == 0 || ep == 0 || !self.is_epoch_allowed_live(ch, ep) {
            return None;
        }
        let key = self.keys.read().ok()?.get(&(ch, ep))?.clone();
        let seq = {
            let mut seq_map = self.tx_seq.lock().ok()?;
            let entry = seq_map.entry((ch, ep)).or_insert(0);
            let s = *entry;
            *entry = s.checked_add(1)?;
            s
        };
        let pkt = seal_voice_e2ee(
            &key,
            &self.sender_identity,
            self.my_user_id,
            self.sender_instance_id,
            seq,
            kind,
        )
        .ok()?;
        Some(UdpVoiceWire::E2eeFrame(pkt))
    }

    fn open_incoming(&self, wire: UdpVoiceWire) -> Option<DecodedVoiceEvent> {
        let UdpVoiceWire::E2eeFrame(pkt) = wire else {
            return None;
        };
        let active_ch = self.active_channel();
        if active_ch == 0 || pkt.channel_id != active_ch {
            return None;
        }
        if !self.is_epoch_allowed_live(pkt.channel_id, pkt.epoch) {
            return None;
        }
        let sender_ed_vk = if pkt.sender_id == self.my_user_id {
            self.sender_identity.public_keys().ed25519_vk
        } else {
            *self.peer_ed25519_keys.read().ok()?.get(&pkt.sender_id)?
        };
        let key = self
            .keys
            .read()
            .ok()?
            .get(&(pkt.channel_id, pkt.epoch))?
            .clone();

        // Pre-check replay without allocating; throttle bad-sig CPU floods before Ed25519 verification.
        {
            let replay_map = self.rx_replay.lock().ok()?;
            if !check_replay_map(
                &replay_map,
                pkt.channel_id,
                pkt.epoch,
                pkt.sender_id,
                pkt.sender_instance_id,
                pkt.seq,
            ) {
                return None;
            }
        }
        if !self.allow_peer_verify(pkt.sender_id) {
            return None;
        }
        let kind = open_voice_e2ee_stateless(&key, &sender_ed_vk, &pkt).ok()?;
        {
            let mut replay_map = self.rx_replay.lock().ok()?;
            if !check_replay_map(
                &replay_map,
                pkt.channel_id,
                pkt.epoch,
                pkt.sender_id,
                pkt.sender_instance_id,
                pkt.seq,
            ) {
                return None;
            }
            commit_replay_map(
                &mut replay_map,
                pkt.channel_id,
                pkt.epoch,
                pkt.sender_id,
                pkt.sender_instance_id,
                pkt.seq,
            );
        }
        Some(DecodedVoiceEvent {
            sender_id: pkt.sender_id,
            sender_instance_id: pkt.sender_instance_id,
            channel_id: pkt.channel_id,
            seq: pkt.seq,
            kind,
        })
    }
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_udp_voice_loops(
    udp_sock: Arc<UdpSocket>,
    mut c2s_tx_cipher: UdpVoiceSender,
    mut s2c_rx_cipher: UdpVoiceReceiver,
    udp_session_id: u64,
    voice_crypto: Arc<SharedVoiceCrypto>,
    mut voice_rx: mpsc::Receiver<VoicePayloadKind>,
    keepalive_notify: Arc<Notify>,
    abort_notify: Arc<Notify>,
    event_tx: crate::core::bounded_queue::ClientEventSender,
    wakeup: Option<WakeupSlot>,
) -> Vec<JoinHandle<()>> {
    let tx_sock = Arc::clone(&udp_sock);
    let tx_vc = Arc::clone(&voice_crypto);
    let tx_abort = Arc::clone(&abort_notify);
    let h1 = tokio::spawn(async move {
        let mut ka_ticker = tokio::time::interval(Duration::from_secs(10));
        ka_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tx_abort.notified() => break,
                maybe_kind = voice_rx.recv() => {
                    let Some(kind) = maybe_kind else { break };
                    let Some(wire) = tx_vc.seal_outgoing(&kind) else {
                        continue;
                    };
                    if let Ok(plain) = encode_bounded(&wire, MAX_UDP_PACKET_LEN - UDP_WIRE_OVERHEAD_BYTES)
                        && let Ok(bytes) = c2s_tx_cipher.seal_packet(udp_session_id, &plain)
                    {
                        let _ = tx_sock.send(&bytes).await;
                    }
                }
                _ = keepalive_notify.notified() => {
                    let ch = tx_vc.active_channel();
                    if ch != 0 {
                        send_udp_keepalive(&tx_sock, &mut c2s_tx_cipher, udp_session_id, ch).await;
                    }
                }
                _ = ka_ticker.tick() => {
                    let ch = tx_vc.active_channel();
                    if ch != 0 {
                        send_udp_keepalive(&tx_sock, &mut c2s_tx_cipher, udp_session_id, ch).await;
                    }
                }
            }
        }
    });

    let rx_sock = udp_sock;
    let rx_vc = voice_crypto;
    let h2 = tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        let mut last_ui_wake = Instant::now() - Duration::from_secs(1);
        loop {
            let len = match tokio::select! {
                _ = abort_notify.notified() => break,
                r = rx_sock.recv(&mut buf) => r,
            } {
                Ok(n) => n,
                // Ignore transient Windows ICMP Port Unreachable (`WSAECONNRESET` / 10054) errors on connected UDP.
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::ConnectionReset | ErrorKind::Interrupted | ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            };
            if let Ok(bytes) = s2c_rx_cipher.open_packet(udp_session_id, &buf[..len])
                && let Ok(wire) = decode_voice_wire(&bytes)
                && let Some(decoded) = rx_vc.open_incoming(wire)
            {
                if let Some(fallback_ev) = rx_vc.deliver_or_return(decoded) {
                    event_tx.send_lossy(ClientEvent::Voice(fallback_ev));
                    if let Some(ref w) = wakeup {
                        notify_wakeup_slot(w);
                    }
                } else if last_ui_wake.elapsed() >= Duration::from_millis(80)
                    && let Some(ref w) = wakeup
                {
                    last_ui_wake = Instant::now();
                    notify_wakeup_slot(w);
                }
            }
        }
    });

    vec![h1, h2]
}

async fn send_udp_keepalive(
    sock: &UdpSocket,
    cipher: &mut UdpVoiceSender,
    session_id: u64,
    channel_id: ChannelId,
) {
    let wire = UdpVoiceWire::KeepAlive { channel_id };
    if let Ok(plain) = encode_bounded(&wire, MAX_UDP_PACKET_LEN - UDP_WIRE_OVERHEAD_BYTES)
        && let Ok(bytes) = cipher.seal_packet(session_id, &plain)
    {
        let _ = sock.send(&bytes).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cescord_crypto::group_keys::ChannelEpochKey;

    #[test]
    fn install_voice_key_prunes_inactive_channels_to_two_latest_epochs() {
        let id = HybridUserIdentity::generate().expect("identity");
        let vc = SharedVoiceCrypto::new(1, id).expect("voice crypto");
        assert_eq!(vc.active_channel(), 0);
        for ep in 1u64..=6 {
            let ek = ChannelEpochKey::from_raw(99, ep, [ep as u8; 32]);
            vc.install_voice_key(ek.derive_voice_epoch_key());
        }
        let kept: Vec<EpochId> = vc
            .keys
            .read()
            .unwrap()
            .keys()
            .filter(|&&(cid, _)| cid == 99)
            .map(|&(_, ep)| ep)
            .collect();
        assert_eq!(kept.len(), 2);
        assert!(kept.contains(&5) && kept.contains(&6));
    }
}
