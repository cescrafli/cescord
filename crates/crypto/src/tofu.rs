use crate::error::CryptoError;
use crate::identity::{
    format_fingerprint_short, user_bundle_fingerprint, validate_public_identity_keys,
    verify_signed_prekey,
};
use cescord_proto::{PublicIdentityKeys, SignedPrekeyBundle, UserId, UserPublicBundle};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TofuDecision {
    FirstUsePin,
    VerifiedMatch,
    KeyMismatch {
        expected: [u8; 32],
        received: [u8; 32],
    },
}

/// Pure Trust-On-First-Use evaluator usable for both Server keys and Peer User bundles.
pub fn evaluate_tofu(pinned: Option<&[u8; 32]>, received: &[u8; 32]) -> TofuDecision {
    match pinned {
        None => TofuDecision::FirstUsePin,
        Some(exp) if exp == received => TofuDecision::VerifiedMatch,
        Some(exp) => TofuDecision::KeyMismatch {
            expected: *exp,
            received: *received,
        },
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTofuConflict {
    pub user_id: UserId,
    pub expected_fp: [u8; 32],
    pub received_bundle: UserPublicBundle,
    pub received_fp: [u8; 32],
}

/// Client-side in-memory Peer TOFU verifier tracking trusted user public bundles & monotonic signed prekeys.
#[derive(Default)]
pub struct PeerTrustDirectory {
    pinned: HashMap<UserId, [u8; 32]>,
    verified_bundles: HashMap<UserId, UserPublicBundle>,
    verified_prekeys: HashMap<UserId, SignedPrekeyBundle>,
    conflicts: HashMap<UserId, PeerTofuConflict>,
}

impl PeerTrustDirectory {
    pub fn seed_pinned(&mut self, initial: impl IntoIterator<Item = (UserId, [u8; 32])>) {
        for (uid, fp) in initial {
            self.pinned.insert(uid, fp);
        }
    }

    fn record_verified_prekey(
        &mut self,
        bundle: &UserPublicBundle,
        pre_verified: bool,
    ) -> Result<(), CryptoError> {
        let Some(ref spk) = bundle.signed_prekey else {
            return Ok(());
        };
        if !pre_verified && verify_signed_prekey(&bundle.keys, spk).is_err() {
            return Ok(());
        }
        if let Some(prev) = self.verified_prekeys.get(&bundle.user_id) {
            if spk.prekey_id < prev.prekey_id {
                return Ok(());
            }
            if spk.prekey_id == prev.prekey_id {
                if spk == prev {
                    return Ok(());
                }
                return Err(CryptoError::InvalidKey(
                    "conflicting signed prekey received for the same prekey_id",
                ));
            }
        }
        self.verified_prekeys.insert(bundle.user_id, spk.clone());
        Ok(())
    }

    /// Evaluates an incoming `UserPublicBundle` against identity key validity and pinned Peer TOFU state.
    /// Rejects invalid public keys without pinning, verifies `signed_prekey` once, refuses conflicting
    /// prekey swaps under an identical `prekey_id`, and isolates identity key mismatches until confirmed.
    pub fn ingest_bundle(
        &mut self,
        mut bundle: UserPublicBundle,
    ) -> Result<TofuDecision, CryptoError> {
        validate_public_identity_keys(&bundle.keys)?;
        let fp = user_bundle_fingerprint(&bundle.keys);
        let decision = evaluate_tofu(self.pinned.get(&bundle.user_id), &fp);
        match decision {
            TofuDecision::FirstUsePin => {
                if let Some(ref spk) = bundle.signed_prekey
                    && verify_signed_prekey(&bundle.keys, spk).is_err()
                {
                    bundle.signed_prekey = None;
                }
                self.pinned.insert(bundle.user_id, fp);
                self.conflicts.remove(&bundle.user_id);
                let _ = self.record_verified_prekey(&bundle, true);
                self.verified_bundles.insert(bundle.user_id, bundle);
            }
            TofuDecision::VerifiedMatch => {
                if let Some(ref spk) = bundle.signed_prekey
                    && verify_signed_prekey(&bundle.keys, spk).is_err()
                {
                    bundle.signed_prekey = None;
                }
                self.conflicts.remove(&bundle.user_id);
                self.record_verified_prekey(&bundle, true)?;
                if bundle.signed_prekey.is_none()
                    && let Some(prev_pk) = self.verified_prekeys.get(&bundle.user_id).cloned()
                {
                    bundle.signed_prekey = Some(prev_pk);
                }
                self.verified_bundles.insert(bundle.user_id, bundle);
            }
            TofuDecision::KeyMismatch { expected, received } => {
                if let Some(ref spk) = bundle.signed_prekey
                    && verify_signed_prekey(&bundle.keys, spk).is_err()
                {
                    bundle.signed_prekey = None;
                }
                self.conflicts.insert(
                    bundle.user_id,
                    PeerTofuConflict {
                        user_id: bundle.user_id,
                        expected_fp: expected,
                        received_bundle: bundle,
                        received_fp: received,
                    },
                );
            }
        }
        Ok(decision)
    }

    /// Manually trusts a changed peer key after user confirmation.
    pub fn accept_conflict(&mut self, user_id: UserId) -> Option<[u8; 32]> {
        let conflict = self.conflicts.remove(&user_id)?;
        self.pinned.insert(user_id, conflict.received_fp);
        self.verified_prekeys.remove(&user_id);
        let _ = self.record_verified_prekey(&conflict.received_bundle, false);
        self.verified_bundles
            .insert(user_id, conflict.received_bundle);
        Some(conflict.received_fp)
    }

    pub fn get_verified_keys(&self, user_id: UserId) -> Result<&PublicIdentityKeys, CryptoError> {
        if let Some(c) = self.conflicts.get(&user_id) {
            return Err(CryptoError::PeerTofuConflict {
                user_id,
                expected: format_fingerprint_short(&c.expected_fp),
                received: format_fingerprint_short(&c.received_fp),
            });
        }
        self.verified_bundles
            .get(&user_id)
            .map(|b| &b.keys)
            .ok_or_else(|| {
                CryptoError::MissingState(format!("public key bundle for user #{user_id}"))
            })
    }

    pub fn get_verified_prekey(&self, user_id: UserId) -> Result<&SignedPrekeyBundle, CryptoError> {
        if let Some(c) = self.conflicts.get(&user_id) {
            return Err(CryptoError::PeerTofuConflict {
                user_id,
                expected: format_fingerprint_short(&c.expected_fp),
                received: format_fingerprint_short(&c.received_fp),
            });
        }
        self.verified_prekeys.get(&user_id).ok_or_else(|| {
            CryptoError::MissingState(format!("active signed prekey for user #{user_id}"))
        })
    }

    pub fn get_verified_fp(&self, user_id: UserId) -> Option<[u8; 32]> {
        if self.conflicts.contains_key(&user_id) {
            return None;
        }
        self.pinned.get(&user_id).copied()
    }

    pub fn active_conflicts(&self) -> Vec<PeerTofuConflict> {
        self.conflicts.values().cloned().collect()
    }

    pub fn has_conflict(&self, user_id: UserId) -> bool {
        self.conflicts.contains_key(&user_id)
    }
}
