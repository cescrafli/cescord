mod bridging;
mod epochs;
mod kick_rotation;
mod prekeys;

pub use bridging::{
    channel_epoch_bounds, prioritize_channel_epoch_sync, request_next_epoch_page_if_needed,
    send_epoch_sync_request,
};
pub use epochs::{
    apply_signed_epoch, apply_signed_epoch_with_mode, authorized_verified_recipients,
    drain_pending_epochs, ensure_channel_epoch, ensure_channel_epoch_for_voice,
    ingest_epoch_batch_smart,
};
pub use kick_rotation::{
    check_kick_rotation_after_sync, drive_paced_e2ee_queues, process_pending_kick_rotations,
    rotate_channels_excluding_user,
};
pub use prekeys::{
    purge_local_epoch_cache_now, reconcile_prekey_with_server, rotate_my_signed_prekey_now,
    set_strict_ephemeral_fs_mode,
};

use crate::core::state::ActiveSession;
use crate::net::SharedVoiceCrypto;
use crate::store::TofuTrustStore;
use cescord_crypto::identity::{compute_safety_number, user_bundle_fingerprint};
use cescord_crypto::tofu::{PeerTrustDirectory, TofuDecision};
use cescord_proto::{UserId, UserPublicBundle};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub(super) const MAX_PENDING_EPOCHS: usize = 512;
pub(super) const EPOCH_SYNC_PACING: Duration = Duration::from_millis(200);
pub(super) const KICK_ROTATION_PACING: Duration = Duration::from_millis(350);
pub(super) const MAX_BRIDGE_STALLS: u8 = 3;

pub fn ingest_bundles_into_directory(
    bundles: &[UserPublicBundle],
    dir: &mut PeerTrustDirectory,
    verified_safety: &mut HashSet<UserId>,
    server_scope: &str,
    store: Option<&Arc<TofuTrustStore>>,
    rt_handle: Option<&tokio::runtime::Handle>,
    voice_crypto: Option<&SharedVoiceCrypto>,
) {
    let mut first_use_pins = Vec::new();
    for b in bundles {
        let uid = b.user_id;
        let ed_vk = b.keys.ed25519_vk;
        let Ok(decision) = dir.ingest_bundle(b.clone()) else {
            continue;
        };
        match decision {
            TofuDecision::FirstUsePin => {
                first_use_pins.push((uid, user_bundle_fingerprint(&b.keys)));
                if let Some(vc) = voice_crypto {
                    vc.set_peer_ed25519_key(uid, ed_vk);
                }
            }
            TofuDecision::KeyMismatch { .. } => {
                verified_safety.remove(&uid);
                if let Some(vc) = voice_crypto {
                    vc.remove_peer_key(uid);
                }
            }
            TofuDecision::VerifiedMatch => {
                if let Some(vc) = voice_crypto {
                    vc.set_peer_ed25519_key(uid, ed_vk);
                }
            }
        }
    }
    if !first_use_pins.is_empty()
        && let Some(st) = store
    {
        let st_clone = Arc::clone(st);
        let scope_own = server_scope.to_string();
        if let Some(rt) = rt_handle {
            rt.spawn_blocking(move || {
                let _ = st_clone.pin_peers_batch(&scope_own, &first_use_pins);
            });
        } else {
            let _ = st_clone.pin_peers_batch(&scope_own, &first_use_pins);
        }
    }
}

pub fn accept_peer_tofu_conflict(sess: &mut ActiveSession, data_root: &Path, user_id: UserId) {
    sess.e2ee.verified_safety_peers.remove(&user_id);
    sess.e2ee.stalled_epoch_bridges.clear();
    if let Some(new_fp) = sess.e2ee.peer_trust.accept_conflict(user_id) {
        if let Ok(pk) = sess.e2ee.peer_trust.get_verified_keys(user_id) {
            sess.conn
                .voice_crypto
                .set_peer_ed25519_key(user_id, pk.ed25519_vk);
        }
        let store_opt = sess.trust_store.clone();
        let fallback_dir = data_root.join("client");
        let scope = sess.server_scope.clone();
        let tx = sess.bg_tx.clone();
        let wakeup = Arc::clone(&sess.wakeup);
        sess.rt_handle.spawn_blocking(move || {
            let res = match store_opt {
                Some(st) => st.pin_peer(&scope, user_id, &new_fp),
                None => TofuTrustStore::open(&fallback_dir)
                    .and_then(|st| st.pin_peer(&scope, user_id, &new_fp)),
            };
            if let Err(e) = res {
                let _ = tx.send_worker_blocking(crate::core::state::BgOpResult::Error(format!(
                    "Failed to persist peer TOFU approval: {e}"
                )));
                crate::notify_wakeup_slot(&wakeup);
            }
        });
    }
}

/// Computes symmetric out-of-band Safety Number `(formatted_digits, is_verified)` for `peer_id`.
pub fn peer_safety_number(sess: &ActiveSession, peer_id: UserId) -> Option<(String, bool)> {
    let peer_keys = sess.e2ee.peer_trust.get_verified_keys(peer_id).ok()?;
    let my_fp = user_bundle_fingerprint(&sess.user_identity.public_keys());
    let peer_fp = user_bundle_fingerprint(peer_keys);
    let digits = compute_safety_number(&my_fp, &peer_fp);
    let verified = sess.e2ee.verified_safety_peers.contains(&peer_id);
    Some((digits, verified))
}

pub fn verify_peer_safety_number(
    sess: &mut ActiveSession,
    data_root: &Path,
    peer_id: UserId,
) -> Result<(), String> {
    let peer_keys = sess
        .e2ee
        .peer_trust
        .get_verified_keys(peer_id)
        .map_err(|e| format!("Peer key is not verified yet: {e}"))?;
    let fp = user_bundle_fingerprint(peer_keys);
    sess.e2ee.verified_safety_peers.insert(peer_id);
    let store_opt = sess.trust_store.clone();
    let fallback_dir = data_root.join("client");
    let scope = sess.server_scope.clone();
    let tx = sess.bg_tx.clone();
    let wakeup = Arc::clone(&sess.wakeup);
    sess.rt_handle.spawn_blocking(move || {
        let res = match store_opt {
            Some(st) => st.mark_safety_verified(&scope, peer_id, &fp),
            None => TofuTrustStore::open(&fallback_dir)
                .and_then(|st| st.mark_safety_verified(&scope, peer_id, &fp)),
        };
        if let Err(e) = res {
            let _ = tx.send_worker_blocking(crate::core::state::BgOpResult::Error(format!(
                "Failed to persist Safety Number verification: {e}"
            )));
            crate::notify_wakeup_slot(&wakeup);
        }
    });
    Ok(())
}
