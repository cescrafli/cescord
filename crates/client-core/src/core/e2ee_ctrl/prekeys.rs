use crate::core::state::{ActiveSession, BgOpResult};
use cescord_crypto::identity::verify_signed_prekey;
use cescord_proto::{ControlClientFrame, UserPublicBundle};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PREKEY_PUBLISH_RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// Checks whether the server's snapshot advertises our current local `active_prekey` ID.
/// If a local active prekey was imported from a `.cescord-id` backup or lags behind the server's
/// verified dual-signed prekey, performs a single authenticated rotation/fast-forward to `base_id + 1`.
pub fn reconcile_prekey_with_server(sess: &mut ActiveSession, server_bundles: &[UserPublicBundle]) {
    let Some(local_spk) = sess.e2ee.active_prekey.clone() else {
        sess.e2ee.prekey_publish_confirmed = true;
        return;
    };
    let server_spk_opt = server_bundles
        .iter()
        .find(|b| b.user_id == sess.me.id)
        .and_then(|b| b.signed_prekey.as_ref());

    let needs_imported_rotation = sess.e2ee.active_is_imported;
    if needs_imported_rotation || server_spk_opt.is_some_and(|s| s.prekey_id > local_spk.prekey_id)
    {
        if let Some(server_spk) = server_spk_opt
            && server_spk.prekey_id > local_spk.prekey_id
            && verify_signed_prekey(&sess.user_identity.public_keys(), server_spk).is_err()
        {
            sess.e2ee.prekey_recovery_halted = true;
            sess.e2ee.prekey_publish_confirmed = true;
            sess.moderation.record_alert(
                "SECURITY WARNING: Server advertised a higher signed prekey ID with an invalid self-signature. Automatic recovery halted.".into(),
            );
            return;
        }
        let base_id = server_spk_opt.map_or(local_spk.prekey_id, |s| {
            s.prekey_id.max(local_spk.prekey_id)
        });
        let Some(target_next_id) = base_id.checked_add(1) else {
            sess.e2ee.prekey_recovery_halted = true;
            sess.e2ee.prekey_publish_confirmed = true;
            sess.moderation.record_alert(
                "SECURITY WARNING: Server signed prekey ID overflowed u64. Automatic recovery halted.".into(),
            );
            return;
        };
        if sess.e2ee.prekey_fast_forwarded_once {
            sess.e2ee.prekey_recovery_halted = true;
            sess.e2ee.prekey_publish_confirmed = true;
            sess.bg_tx.send_ui(BgOpResult::Error(
                "Signed prekey rotation after backup restore failed or was rejected by the server. Automatic retries halted."
                    .into(),
            ));
            sess.notify_wakeup();
            return;
        }
        sess.e2ee.prekey_fast_forwarded_once = true;
        sess.e2ee.prekey_publish_confirmed = false;
        sess.e2ee.last_prekey_publish_attempt = Some(Instant::now());

        let Some(ref st) = sess.trust_store else {
            sess.e2ee.prekey_recovery_halted = true;
            sess.e2ee.prekey_publish_confirmed = true;
            return;
        };
        let store = Arc::clone(st);
        let addr = sess.server_addr.clone();
        let fp = sess.conn.server_fingerprint;
        let uname = sess.me.username.clone();
        let id = sess.user_identity.clone();
        let tx = sess.bg_tx.clone();
        let wakeup = Arc::clone(&sess.wakeup);
        let now_ms = crate::unix_now_ms();
        let old_id = local_spk.prekey_id;
        let reason_label = if needs_imported_rotation
            && !server_spk_opt.is_some_and(|s| s.prekey_id > local_spk.prekey_id)
        {
            "Imported identity backup prekey rotated"
        } else {
            "Older identity backup restored"
        };
        sess.rt_handle.spawn_blocking(move || {
            match store.ensure_or_rotate_prekeys_with_min_id(
                &addr,
                Some(&fp),
                &uname,
                &id,
                now_ms,
                true,
                Some(target_next_id),
            ) {
                Ok(state) => {
                    let new_id = state.active_bundle.prekey_id;
                    let _ = tx.send_worker_blocking(BgOpResult::PrekeyRotated {
                        secrets: state.secrets,
                        active_bundle: state.active_bundle,
                        active_is_imported: state.active_is_imported,
                        imported_prekey_ids: state.imported_prekey_ids,
                        grace_count: state.grace_count,
                        notice: Some(format!(
                            "{reason_label} (prekey #{old_id} -> #{new_id}). Export a fresh .cescord-id backup in Settings."
                        )),
                    });
                }
                Err(e) => {
                    let _ = tx.send_worker_blocking(BgOpResult::PrekeyFastForwardFailed(e));
                }
            }
            crate::notify_wakeup_slot(&wakeup);
        });
        return;
    }

    if let Some(server_spk) = server_spk_opt
        && server_spk.prekey_id == local_spk.prekey_id
    {
        sess.e2ee.prekey_publish_confirmed = true;
        sess.e2ee.last_prekey_publish_attempt = None;
        return;
    }

    sess.e2ee.prekey_publish_confirmed = false;
    sess.e2ee.last_prekey_publish_attempt = Some(Instant::now());
    sess.conn
        .send(ControlClientFrame::PublishSignedPrekey(local_spk));
}

pub(super) fn maybe_retry_prekey_publish(sess: &mut ActiveSession) {
    if sess.e2ee.prekey_publish_confirmed || sess.e2ee.prekey_recovery_halted {
        return;
    }
    let Some(local_spk) = sess.e2ee.active_prekey.clone() else {
        return;
    };
    let due = sess
        .e2ee
        .last_prekey_publish_attempt
        .is_none_or(|ts| ts.elapsed() >= PREKEY_PUBLISH_RETRY_INTERVAL);
    if due {
        sess.e2ee.last_prekey_publish_attempt = Some(Instant::now());
        sess.conn
            .send(ControlClientFrame::PublishSignedPrekey(local_spk));
    }
}

/// Rotates this device's signed prekey immediately off-thread and publishes the new bundle upon completion.
pub fn rotate_my_signed_prekey_now(sess: &mut ActiveSession) {
    let Some(ref st) = sess.trust_store else {
        sess.bg_tx.send_ui(BgOpResult::Error(
            "Local DPAPI keystore storage is required to rotate signed prekeys.".into(),
        ));
        sess.notify_wakeup();
        return;
    };
    let store = Arc::clone(st);
    let addr = sess.server_addr.clone();
    let fp = sess.conn.server_fingerprint;
    let uname = sess.me.username.clone();
    let id = sess.user_identity.clone();
    let tx = sess.bg_tx.clone();
    let wakeup = Arc::clone(&sess.wakeup);
    let now_ms = crate::unix_now_ms();
    sess.rt_handle.spawn_blocking(move || {
        match store.ensure_or_rotate_prekeys(&addr, Some(&fp), &uname, &id, now_ms, true) {
            Ok(state) => {
                let _ = tx.send_worker_blocking(BgOpResult::PrekeyRotated {
                    secrets: state.secrets,
                    active_bundle: state.active_bundle,
                    active_is_imported: state.active_is_imported,
                    imported_prekey_ids: state.imported_prekey_ids,
                    grace_count: state.grace_count,
                    notice: None,
                });
            }
            Err(e) => {
                let _ = tx.send_worker_blocking(BgOpResult::Error(e));
            }
        }
        crate::notify_wakeup_slot(&wakeup);
    });
}

/// Toggles Strict Ephemeral FS Mode; enabling it immediately purges DPAPI-cached epoch secrets.
pub fn set_strict_ephemeral_fs_mode(sess: &mut ActiveSession, enabled: bool) {
    sess.e2ee.strict_ephemeral_fs = enabled;
    if let Some(ref st) = sess.trust_store {
        let store = Arc::clone(st);
        let scope = sess.server_scope.clone();
        let tx = sess.bg_tx.clone();
        let wakeup = Arc::clone(&sess.wakeup);
        sess.rt_handle.spawn_blocking(move || {
            if let Err(e) = store.set_strict_ephemeral_fs(&scope, enabled) {
                let _ = tx.send_worker_blocking(BgOpResult::Error(e));
                crate::notify_wakeup_slot(&wakeup);
            }
        });
    }
    if enabled {
        purge_local_epoch_cache_now(sess);
    } else {
        sess.pending_banner_notice = Some(
            "Archive Mode enabled: newly unwrapped epoch secrets will be cached with DPAPI for history scrolling."
                .into(),
        );
    }
}

/// Clears DPAPI-cached epoch secrets on disk and historical epoch keys in memory while preserving active live keys.
pub fn purge_local_epoch_cache_now(sess: &mut ActiveSession) {
    sess.e2ee.proposed_epoch_keys.clear();
    sess.e2ee.keyring.purge_non_active_epochs();
    sess.conn.voice_crypto.purge_cached_keys_except_active();
    let Some(ref st) = sess.trust_store else {
        sess.bg_tx
            .send_ui(BgOpResult::EpochCachePurged { removed: 0 });
        sess.notify_wakeup();
        return;
    };
    let store = Arc::clone(st);
    let scope = sess.server_scope.clone();
    let tx = sess.bg_tx.clone();
    let wakeup = Arc::clone(&sess.wakeup);
    let next_gen = sess.e2ee.persist_gen.saturating_add(1);
    sess.e2ee.persist_gen = next_gen;
    let done_tx = sess.e2ee.persist_done_tx.clone();
    let persist_lock = Arc::clone(&sess.e2ee.persist_lock);
    sess.rt_handle.spawn_blocking(move || {
        let _guard = persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        match store.purge_epoch_secrets(&scope) {
            Ok(removed) => {
                let _ = tx.send_worker_blocking(BgOpResult::EpochCachePurged { removed });
            }
            Err(e) => {
                let _ = tx.send_worker_blocking(BgOpResult::Error(e));
            }
        }
        let _ = done_tx.send(next_gen);
        crate::notify_wakeup_slot(&wakeup);
    });
}
