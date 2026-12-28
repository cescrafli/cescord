use crate::rooms::role_rank;
use crate::storage::StorageError;
use crate::storage::schema::{
    BANNED_USERS_TABLE, META_TABLE, SESSIONS_TABLE, StoredBanRecord, StoredPrekeyTimestamps,
    StoredSession, StoredUser, USER_BUNDLES_TABLE, USER_PREKEY_TIMESTAMPS_TABLE,
    USER_SESSIONS_TABLE, USERNAMES_TABLE, USERS_TABLE, alloc_id, encode_row, generate_invite_code,
    now_unix_ms,
};
use cescord_crypto::auth::{
    hash_password, random_bytes, token_digest, verify_auth_proof, verify_password,
};
use cescord_crypto::identity::{validate_public_identity_keys, verify_signed_prekey};
use cescord_proto::{
    AuthProof, BannedUserInfo, MAX_DISPLAY_NAME_LEN, MAX_INVITE_CODE_LEN, MAX_MEMBERS_PER_EPOCH,
    MAX_PASSWORD_LEN, MAX_REASON_LEN, MAX_SNAPSHOT_USERS, MAX_STATUS_LINE_LEN, MAX_USERNAME_LEN,
    PresenceStatus, PublicIdentityKeys, Role, SecretToken, SignedPrekeyBundle, UserId, UserProfile,
    UserPublicBundle,
};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata};
use std::sync::OnceLock;

static DUMMY_ARGON2_PHC: OnceLock<String> = OnceLock::new();

fn dummy_argon2_phc() -> &'static str {
    DUMMY_ARGON2_PHC.get_or_init(|| {
        hash_password("cescord_timing_equalizer_dummy_pw_v9")
            .unwrap_or_else(|_| "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into())
    })
}

pub struct UsersRepo<'a> {
    pub(crate) db: &'a Database,
}

fn invite_code_matches(provided: &str, stored_bytes: &[u8]) -> bool {
    let trimmed_in = provided.trim();
    if trimmed_in.is_empty() {
        return false;
    }
    let Ok(stored_str) = std::str::from_utf8(stored_bytes) else {
        return false;
    };
    let trimmed_stored = stored_str.trim();
    !trimmed_stored.is_empty()
        && blake3::hash(trimmed_in.as_bytes()) == blake3::hash(trimmed_stored.as_bytes())
}

fn replace_user_session_tx(
    write_txn: &redb::WriteTransaction,
    user_id: UserId,
    now_ms: u64,
) -> Result<SecretToken, StorageError> {
    let token = SecretToken::new(random_bytes::<32>()?);
    let t_digest = token_digest(token.as_bytes());
    let sess = StoredSession {
        user_id,
        expires_unix_ms: now_ms.saturating_add(30 * 24 * 3600 * 1000),
    };
    let mut sessions = write_txn.open_table(SESSIONS_TABLE)?;
    let mut user_sessions = write_txn.open_table(USER_SESSIONS_TABLE)?;
    let old_digests: Vec<[u8; 32]> = user_sessions
        .range((user_id, &[0u8; 32])..=(user_id, &[0xFFu8; 32]))?
        .map(|res| res.map(|(k, _)| *k.value().1))
        .collect::<Result<Vec<_>, _>>()?;
    for d in old_digests {
        user_sessions.remove((user_id, &d))?;
        sessions.remove(&d)?;
    }
    sessions.insert(&t_digest, encode_row(&sess)?.as_slice())?;
    user_sessions.insert((user_id, &t_digest), ())?;
    Ok(token)
}

impl<'a> UsersRepo<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn register_user(
        &self,
        username: &str,
        display_name: &str,
        password: &str,
        invite_code: &str,
        allow_open_registration: bool,
        duck_color: [u8; 3],
        public_keys: &PublicIdentityKeys,
        signed_prekey: &SignedPrekeyBundle,
        transcript_hash: &[u8; 32],
        auth_proof: &AuthProof,
    ) -> Result<(UserProfile, SecretToken, UserPublicBundle), StorageError> {
        let clean_user = username.trim();
        if clean_user.len() < 2
            || clean_user.len() > MAX_USERNAME_LEN
            || !clean_user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(StorageError::Validation(format!(
                "Username must be 2-{MAX_USERNAME_LEN} characters (letters, digits, _, -)."
            )));
        }
        if password.chars().count() < 6 || password.len() > MAX_PASSWORD_LEN {
            return Err(StorageError::Validation(format!(
                "Password must be 6-{MAX_PASSWORD_LEN} characters."
            )));
        }
        if invite_code.len() > MAX_INVITE_CODE_LEN {
            return Err(StorageError::Validation(
                "Invite code exceeds maximum length.".into(),
            ));
        }

        let lower = clean_user.to_ascii_lowercase();
        {
            let read_txn = self.db.begin_read()?;
            let users_tbl = read_txn.open_table(USERS_TABLE)?;
            let banned_tbl = read_txn.open_table(BANNED_USERS_TABLE)?;
            let total_users = users_tbl.len()?;
            let banned_count = banned_tbl.len()?;
            if total_users.saturating_sub(banned_count) >= MAX_MEMBERS_PER_EPOCH as u64 {
                return Err(StorageError::QuotaExceeded(format!(
                    "Server reached maximum capacity of {MAX_MEMBERS_PER_EPOCH} active members."
                )));
            }
            if total_users > 0 && !allow_open_registration {
                let meta = read_txn.open_table(META_TABLE)?;
                let stored = meta.get("invite_code")?.ok_or_else(|| {
                    StorageError::Unauthorized("Server invite code is not configured.".into())
                })?;
                if !invite_code_matches(invite_code, stored.value()) {
                    return Err(StorageError::Unauthorized(
                        "Invalid or empty server invite code.".into(),
                    ));
                }
            }
            let usernames = read_txn.open_table(USERNAMES_TABLE)?;
            if usernames.get(lower.as_str())?.is_some() {
                return Err(StorageError::Validation(
                    "Username is already taken.".into(),
                ));
            }
        }

        validate_public_identity_keys(public_keys)?;
        verify_signed_prekey(public_keys, signed_prekey)?;
        let context = format!("register:{lower}");
        verify_auth_proof(public_keys, transcript_hash, &context, auth_proof)?;

        let trimmed_disp: String = display_name
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_DISPLAY_NAME_LEN)
            .collect();
        let clean_disp = if trimmed_disp.is_empty() {
            clean_user.to_string()
        } else {
            trimmed_disp
        };
        let password_phc = hash_password(password)?;
        let now = now_unix_ms();

        let write_txn = self.db.begin_write()?;
        let user_id = {
            let users_ro = write_txn.open_table(USERS_TABLE)?;
            let banned_ro = write_txn.open_table(BANNED_USERS_TABLE)?;
            let total_users = users_ro.len()?;
            let banned_count = banned_ro.len()?;
            drop(users_ro);
            drop(banned_ro);

            if total_users.saturating_sub(banned_count) >= MAX_MEMBERS_PER_EPOCH as u64 {
                return Err(StorageError::QuotaExceeded(format!(
                    "Server reached maximum capacity of {MAX_MEMBERS_PER_EPOCH} active members."
                )));
            }
            if total_users > 0 && !allow_open_registration {
                let meta_ro = write_txn.open_table(META_TABLE)?;
                let stored = meta_ro.get("invite_code")?.ok_or_else(|| {
                    StorageError::Unauthorized("Server invite code is not configured.".into())
                })?;
                if !invite_code_matches(invite_code, stored.value()) {
                    return Err(StorageError::Unauthorized(
                        "Invalid server invite code.".into(),
                    ));
                }
            }
            let usernames = write_txn.open_table(USERNAMES_TABLE)?;
            if usernames.get(lower.as_str())?.is_some() {
                return Err(StorageError::Validation(
                    "Username is already taken.".into(),
                ));
            }
            alloc_id(&write_txn, "next_user_id")?
        };
        let role = if user_id == 1 {
            Role::Owner
        } else {
            Role::Member
        };
        let stored = StoredUser {
            id: user_id,
            username: clean_user.to_string(),
            display_name: clean_disp,
            password_phc,
            role,
            duck_color,
            status_line: "Quantum E2EE".into(),
            presence: PresenceStatus::Online,
        };
        let bundle = UserPublicBundle {
            user_id,
            key_version: 1,
            keys: public_keys.clone(),
            signed_prekey: Some(signed_prekey.clone()),
        };

        let token = {
            let mut users = write_txn.open_table(USERS_TABLE)?;
            users.insert(user_id, encode_row(&stored)?.as_slice())?;
            let mut usernames = write_txn.open_table(USERNAMES_TABLE)?;
            usernames.insert(lower.as_str(), user_id)?;
            let mut bundles = write_txn.open_table(USER_BUNDLES_TABLE)?;
            bundles.insert(user_id, encode_row(&bundle)?.as_slice())?;
            let pk_ts = StoredPrekeyTimestamps {
                active_prekey_id: signed_prekey.prekey_id,
                active_published_at_ms: now,
                prev_prekey_id: None,
                prev_retired_at_ms: None,
            };
            let mut pk_ts_tbl = write_txn.open_table(USER_PREKEY_TIMESTAMPS_TABLE)?;
            pk_ts_tbl.insert(user_id, encode_row(&pk_ts)?.as_slice())?;
            drop(users);
            drop(usernames);
            drop(bundles);
            drop(pk_ts_tbl);
            replace_user_session_tx(&write_txn, user_id, now)?
        };
        write_txn.commit()?;
        Ok((stored.to_profile(true), token, bundle))
    }

    pub fn login_password_signed(
        &self,
        username: &str,
        password: &str,
        transcript_hash: &[u8; 32],
        auth_proof: &AuthProof,
    ) -> Result<(UserProfile, SecretToken), StorageError> {
        if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
            return Err(StorageError::Unauthorized(
                "Invalid username or password.".into(),
            ));
        }
        let lower = username.trim().to_ascii_lowercase();
        let read_txn = self.db.begin_read()?;
        let usernames = read_txn.open_table(USERNAMES_TABLE)?;
        let Some(uid_guard) = usernames.get(lower.as_str())? else {
            drop(usernames);
            drop(read_txn);
            let _ = verify_password(password, dummy_argon2_phc());
            return Err(StorageError::Unauthorized(
                "Invalid username or password.".into(),
            ));
        };
        let user_id = uid_guard.value();
        drop(uid_guard);

        let banned = read_txn.open_table(BANNED_USERS_TABLE)?;
        let is_user_banned = banned.get(user_id)?.is_some();

        let users = read_txn.open_table(USERS_TABLE)?;
        let stored: StoredUser = postcard::from_bytes(
            users
                .get(user_id)?
                .ok_or_else(|| StorageError::Unauthorized("User record not found.".into()))?
                .value(),
        )?;

        let bundles = read_txn.open_table(USER_BUNDLES_TABLE)?;
        let bundle: UserPublicBundle = postcard::from_bytes(
            bundles
                .get(user_id)?
                .ok_or_else(|| {
                    StorageError::Unauthorized("User public E2EE key bundle not registered.".into())
                })?
                .value(),
        )?;
        drop(read_txn);

        let context = format!("login:{lower}");
        let pw_ok = verify_password(password, &stored.password_phc);
        let proof_ok =
            verify_auth_proof(&bundle.keys, transcript_hash, &context, auth_proof).is_ok();
        if !pw_ok || !proof_ok {
            return Err(StorageError::Unauthorized(
                "Invalid username, password, or identity proof.".into(),
            ));
        }
        if is_user_banned {
            return Err(StorageError::Unauthorized(
                "Your account has been kicked and banned from this server.".into(),
            ));
        }

        let write_txn = self.db.begin_write()?;
        let token = {
            // Re-check ban status and user existence atomically in Phase 2 to prevent TOCTOU bypass.
            let banned = write_txn.open_table(BANNED_USERS_TABLE)?;
            if banned.get(user_id)?.is_some() {
                return Err(StorageError::Unauthorized(
                    "Your account has been kicked and banned from this server.".into(),
                ));
            }
            drop(banned);
            let users = write_txn.open_table(USERS_TABLE)?;
            if users.get(user_id)?.is_none() {
                return Err(StorageError::Unauthorized("User record not found.".into()));
            }
            drop(users);
            replace_user_session_tx(&write_txn, user_id, now_unix_ms())?
        };
        write_txn.commit()?;
        Ok((stored.to_profile(true), token))
    }

    pub fn gc_expired_sessions(&self) -> Result<usize, StorageError> {
        let now = now_unix_ms();
        let write_txn = self.db.begin_write()?;
        let removed_count = {
            let mut sessions = write_txn.open_table(SESSIONS_TABLE)?;
            let mut user_sessions = write_txn.open_table(USER_SESSIONS_TABLE)?;
            let expired: Vec<(u64, [u8; 32])> = sessions
                .iter()?
                .filter_map(|e| {
                    let (k, v) = e.ok()?;
                    let s: StoredSession = postcard::from_bytes(v.value()).ok()?;
                    (s.expires_unix_ms < now).then_some((s.user_id, *k.value()))
                })
                .collect();
            let cnt = expired.len();
            for (uid, ek) in expired {
                sessions.remove(&ek)?;
                user_sessions.remove((uid, &ek))?;
            }
            cnt
        };
        write_txn.commit()?;
        Ok(removed_count)
    }

    /// Validates a session token + PQC auth proof, burns ALL prior tokens (including the presented one),
    /// and issues a single fresh rotated token atomically so cloned DBs cannot ping-pong logins.
    pub fn login_token_signed(
        &self,
        token: &[u8; 32],
        transcript_hash: &[u8; 32],
        auth_proof: &AuthProof,
    ) -> Result<(UserProfile, SecretToken), StorageError> {
        let t_digest = token_digest(token);
        let now = now_unix_ms();
        let read_txn = self.db.begin_read()?;
        let sessions = read_txn.open_table(SESSIONS_TABLE)?;
        let raw_sess = sessions
            .get(&t_digest)?
            .ok_or_else(|| StorageError::Unauthorized("Session is invalid or expired.".into()))?;
        let sess: StoredSession = postcard::from_bytes(raw_sess.value())?;
        drop(raw_sess);
        if sess.expires_unix_ms < now {
            let uid = sess.user_id;
            drop(sessions);
            drop(read_txn);
            if let Ok(wtx) = self.db.begin_write() {
                if let Ok(mut st) = wtx.open_table(SESSIONS_TABLE) {
                    let _ = st.remove(&t_digest);
                }
                if let Ok(mut ust) = wtx.open_table(USER_SESSIONS_TABLE) {
                    let _ = ust.remove((uid, &t_digest));
                }
                let _ = wtx.commit();
            }
            return Err(StorageError::Unauthorized(
                "Session has expired. Please log in again.".into(),
            ));
        }

        let banned = read_txn.open_table(BANNED_USERS_TABLE)?;
        if banned.get(sess.user_id)?.is_some() {
            return Err(StorageError::Unauthorized(
                "Your account has been kicked and banned from this server.".into(),
            ));
        }

        let users = read_txn.open_table(USERS_TABLE)?;
        let raw_user = users
            .get(sess.user_id)?
            .ok_or_else(|| StorageError::Unauthorized("Account no longer exists.".into()))?;
        let stored: StoredUser = postcard::from_bytes(raw_user.value())?;

        let bundles = read_txn.open_table(USER_BUNDLES_TABLE)?;
        let bundle: UserPublicBundle = postcard::from_bytes(
            bundles
                .get(sess.user_id)?
                .ok_or_else(|| {
                    StorageError::Unauthorized("User public E2EE key bundle not registered.".into())
                })?
                .value(),
        )?;
        drop(read_txn);

        let context = format!("token:{}", stored.username.to_ascii_lowercase());
        verify_auth_proof(&bundle.keys, transcript_hash, &context, auth_proof)?;

        let write_txn = self.db.begin_write()?;
        let rotated = {
            let banned = write_txn.open_table(BANNED_USERS_TABLE)?;
            if banned.get(sess.user_id)?.is_some() {
                return Err(StorageError::Unauthorized(
                    "Your account has been kicked and banned from this server.".into(),
                ));
            }
            drop(banned);
            let users = write_txn.open_table(USERS_TABLE)?;
            if users.get(sess.user_id)?.is_none() {
                return Err(StorageError::Unauthorized(
                    "Account no longer exists.".into(),
                ));
            }
            drop(users);
            let sessions_check = write_txn.open_table(SESSIONS_TABLE)?;
            if sessions_check.get(&t_digest)?.is_none() {
                return Err(StorageError::Unauthorized(
                    "Session token was already rotated or revoked.".into(),
                ));
            }
            drop(sessions_check);
            replace_user_session_tx(&write_txn, sess.user_id, now)?
        };
        write_txn.commit()?;
        Ok((stored.to_profile(true), rotated))
    }

    pub fn ban_user(
        &self,
        target_user_id: UserId,
        actor_name: &str,
        reason: &str,
    ) -> Result<(), StorageError> {
        self.ban_user_authorized(target_user_id, Role::Owner, actor_name, reason)
    }

    pub fn ban_user_authorized(
        &self,
        target_user_id: UserId,
        actor_role: Role,
        actor_name: &str,
        reason: &str,
    ) -> Result<(), StorageError> {
        self.ban_and_revoke_user_authorized(target_user_id, actor_role, actor_name, reason)
    }

    /// Atomically bans `target_user_id` and revokes all of their persisted sessions in one `write_txn`.
    pub fn ban_and_revoke_user_authorized(
        &self,
        target_user_id: UserId,
        actor_role: Role,
        actor_name: &str,
        reason: &str,
    ) -> Result<(), StorageError> {
        let rec = StoredBanRecord {
            user_id: target_user_id,
            banned_by: actor_name
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_DISPLAY_NAME_LEN)
                .collect(),
            reason: reason
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_REASON_LEN)
                .collect(),
            banned_at_ms: now_unix_ms(),
        };
        let bytes = encode_row(&rec)?;
        let write_txn = self.db.begin_write()?;
        {
            let users = write_txn.open_table(USERS_TABLE)?;
            let raw_t = users
                .get(target_user_id)?
                .ok_or_else(|| StorageError::Validation("Target user not found.".into()))?;
            let target: StoredUser = postcard::from_bytes(raw_t.value())?;
            if role_rank(actor_role) <= role_rank(target.role) {
                return Err(StorageError::Unauthorized(
                    "Cannot kick a user with equal or higher role.".into(),
                ));
            }
            drop(raw_t);
            drop(users);
            let mut banned = write_txn.open_table(BANNED_USERS_TABLE)?;
            banned.insert(target_user_id, bytes.as_slice())?;
            drop(banned);
            let mut sessions = write_txn.open_table(SESSIONS_TABLE)?;
            let mut user_sessions = write_txn.open_table(USER_SESSIONS_TABLE)?;
            let old_digests: Vec<[u8; 32]> = user_sessions
                .range((target_user_id, &[0u8; 32])..=(target_user_id, &[0xFFu8; 32]))?
                .map(|res| res.map(|(k, _)| *k.value().1))
                .collect::<Result<Vec<_>, _>>()?;
            for d in old_digests {
                user_sessions.remove((target_user_id, &d))?;
                sessions.remove(&d)?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn unban_user(&self, target_user_id: UserId) -> Result<(), StorageError> {
        let write_txn = self.db.begin_write()?;
        let existed = {
            let users_ro = write_txn.open_table(USERS_TABLE)?;
            let mut banned = write_txn.open_table(BANNED_USERS_TABLE)?;
            if banned.get(target_user_id)?.is_none() {
                false
            } else {
                let total_users = users_ro.len()?;
                let banned_count = banned.len()?;
                if total_users.saturating_sub(banned_count) >= MAX_MEMBERS_PER_EPOCH as u64 {
                    return Err(StorageError::QuotaExceeded(format!(
                        "Cannot unban user because active member count reached {MAX_MEMBERS_PER_EPOCH}."
                    )));
                }
                banned.remove(target_user_id)?.is_some()
            }
        };
        if !existed {
            return Err(StorageError::Validation(
                "That user is not currently banned.".into(),
            ));
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn list_banned_users(&self) -> Result<Vec<BannedUserInfo>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let banned = read_txn.open_table(BANNED_USERS_TABLE)?;
        let users = read_txn.open_table(USERS_TABLE)?;
        let mut out = Vec::new();
        for entry in banned.iter()? {
            let (uid_g, val) = entry?;
            let rec: StoredBanRecord = postcard::from_bytes(val.value())?;
            let (username, display_name) = if let Some(raw_u) = users.get(uid_g.value())?
                && let Ok(u) = postcard::from_bytes::<StoredUser>(raw_u.value())
            {
                (u.username, u.display_name)
            } else {
                (
                    format!("user_{}", rec.user_id),
                    format!("User #{}", rec.user_id),
                )
            };
            out.push(BannedUserInfo {
                user_id: rec.user_id,
                username,
                display_name,
                reason: rec.reason,
                banned_by: rec.banned_by,
                banned_at_ms: rec.banned_at_ms,
            });
        }
        out.sort_by_key(|a| std::cmp::Reverse((a.banned_at_ms, a.user_id)));
        out.truncate(MAX_SNAPSHOT_USERS);
        Ok(out)
    }

    pub fn get_invite_code(&self) -> Result<String, StorageError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(META_TABLE)?;
        let g = meta
            .get("invite_code")?
            .ok_or_else(|| StorageError::Validation("Invite code is not set.".into()))?;
        std::str::from_utf8(g.value())
            .map(|s| s.to_string())
            .map_err(|_| StorageError::Postcard("Corrupted invite code encoding.".into()))
    }

    pub fn set_invite_code(&self, code: &str) -> Result<(), StorageError> {
        let clean = code.trim();
        if clean.is_empty() || clean.len() > MAX_INVITE_CODE_LEN {
            return Err(StorageError::Validation(
                "Invalid invite code length (1..=64).".into(),
            ));
        }
        let write_txn = self.db.begin_write()?;
        {
            let mut meta = write_txn.open_table(META_TABLE)?;
            meta.insert("invite_code", clean.as_bytes())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn rotate_invite_code(&self) -> Result<String, StorageError> {
        let new_code = generate_invite_code()?;
        self.set_invite_code(&new_code)?;
        Ok(new_code)
    }

    pub fn update_signed_prekey(
        &self,
        user_id: UserId,
        spk: SignedPrekeyBundle,
    ) -> Result<UserPublicBundle, StorageError> {
        // Phase 1 (read-only): run ML-DSA-65 verification outside the global `redb` write lock.
        let verified_keys = {
            let read_txn = self.db.begin_read()?;
            let banned = read_txn.open_table(BANNED_USERS_TABLE)?;
            if banned.get(user_id)?.is_some() {
                return Err(StorageError::Unauthorized(
                    "Banned accounts cannot rotate signed prekeys.".into(),
                ));
            }
            let bundles = read_txn.open_table(USER_BUNDLES_TABLE)?;
            let raw = bundles.get(user_id)?.ok_or_else(|| {
                StorageError::Validation("User identity bundle not found.".into())
            })?;
            let bundle: UserPublicBundle = postcard::from_bytes(raw.value())?;
            if let Some(ref prev) = bundle.signed_prekey
                && spk.prekey_id <= prev.prekey_id
            {
                return Err(StorageError::Validation(
                    "New SignedPrekey must have a strictly higher prekey_id.".into(),
                ));
            }
            drop(raw);
            drop(bundles);
            drop(banned);
            drop(read_txn);
            verify_signed_prekey(&bundle.keys, &spk)?;
            bundle.keys
        };

        // Phase 2 (write tx): re-verify ban status, key stability, and monotonicity atomically,
        // and persist server-side receipt/retirement timestamps in `USER_PREKEY_TIMESTAMPS_TABLE`.
        let now_ms = now_unix_ms();
        let write_txn = self.db.begin_write()?;
        let updated = {
            let banned = write_txn.open_table(BANNED_USERS_TABLE)?;
            if banned.get(user_id)?.is_some() {
                return Err(StorageError::Unauthorized(
                    "Banned accounts cannot rotate signed prekeys.".into(),
                ));
            }
            drop(banned);

            let mut bundles = write_txn.open_table(USER_BUNDLES_TABLE)?;
            let raw = bundles.get(user_id)?.ok_or_else(|| {
                StorageError::Validation("User identity bundle not found.".into())
            })?;
            let mut bundle: UserPublicBundle = postcard::from_bytes(raw.value())?;
            drop(raw);

            if bundle.keys != verified_keys {
                return Err(StorageError::Validation(
                    "User identity keys changed while validating signed prekey.".into(),
                ));
            }
            if let Some(ref prev) = bundle.signed_prekey
                && spk.prekey_id <= prev.prekey_id
            {
                return Err(StorageError::Validation(
                    "New SignedPrekey must have a strictly higher prekey_id.".into(),
                ));
            }

            let mut pk_ts_tbl = write_txn.open_table(USER_PREKEY_TIMESTAMPS_TABLE)?;
            let prev_active_id = pk_ts_tbl
                .get(user_id)?
                .and_then(|g| postcard::from_bytes::<StoredPrekeyTimestamps>(g.value()).ok())
                .map(|ts| ts.active_prekey_id)
                .or_else(|| bundle.signed_prekey.as_ref().map(|p| p.prekey_id));
            let new_ts = StoredPrekeyTimestamps {
                active_prekey_id: spk.prekey_id,
                active_published_at_ms: now_ms,
                prev_prekey_id: prev_active_id,
                prev_retired_at_ms: prev_active_id.map(|_| now_ms),
            };
            pk_ts_tbl.insert(user_id, encode_row(&new_ts)?.as_slice())?;
            drop(pk_ts_tbl);

            bundle.signed_prekey = Some(spk);
            bundle.key_version = bundle.key_version.saturating_add(1);
            bundles.insert(user_id, encode_row(&bundle)?.as_slice())?;
            bundle
        };
        write_txn.commit()?;
        Ok(updated)
    }

    pub fn is_banned(&self, user_id: UserId) -> Result<bool, StorageError> {
        let read_txn = self.db.begin_read()?;
        let banned = read_txn.open_table(BANNED_USERS_TABLE)?;
        Ok(banned.get(user_id)?.is_some())
    }

    /// Re-verifies inside `UserLoginGuard` that the account is unbanned, reloads its current
    /// `UserProfile` (preventing stale `Role` admission after a concurrent `SetUserRole`), and
    /// verifies that `token` is still live in `SESSIONS_TABLE`.
    pub fn verify_active_login_admissible(
        &self,
        user_id: UserId,
        token: &[u8; 32],
    ) -> Result<UserProfile, StorageError> {
        let now = now_unix_ms();
        let t_digest = token_digest(token);
        let read_txn = self.db.begin_read()?;
        let banned = read_txn.open_table(BANNED_USERS_TABLE)?;
        if banned.get(user_id)?.is_some() {
            return Err(StorageError::Unauthorized(
                "Your account has been kicked and banned from this server.".into(),
            ));
        }
        let sessions = read_txn.open_table(SESSIONS_TABLE)?;
        let Some(raw_sess) = sessions.get(&t_digest)? else {
            return Err(StorageError::Unauthorized(
                "Session was superseded or revoked by a newer login.".into(),
            ));
        };
        let sess: StoredSession = postcard::from_bytes(raw_sess.value())?;
        if sess.user_id != user_id || sess.expires_unix_ms < now {
            return Err(StorageError::Unauthorized(
                "Session is invalid or expired.".into(),
            ));
        }
        let users = read_txn.open_table(USERS_TABLE)?;
        let raw_user = users
            .get(user_id)?
            .ok_or_else(|| StorageError::Unauthorized("User record not found.".into()))?;
        let stored: StoredUser = postcard::from_bytes(raw_user.value())?;
        Ok(stored.to_profile(true))
    }

    pub fn set_user_role(
        &self,
        target_user_id: UserId,
        role: Role,
    ) -> Result<UserProfile, StorageError> {
        let write_txn = self.db.begin_write()?;
        let updated = {
            let banned = write_txn.open_table(BANNED_USERS_TABLE)?;
            if banned.get(target_user_id)?.is_some() {
                return Err(StorageError::Validation(
                    "Cannot change role of a banned user.".into(),
                ));
            }
            drop(banned);
            let mut users = write_txn.open_table(USERS_TABLE)?;
            let raw = users
                .get(target_user_id)?
                .ok_or_else(|| StorageError::Validation("User not found.".into()))?;
            let mut stored: StoredUser = postcard::from_bytes(raw.value())?;
            drop(raw);
            stored.role = role;
            let bytes = encode_row(&stored)?;
            users.insert(target_user_id, bytes.as_slice())?;
            stored.to_profile(true)
        };
        write_txn.commit()?;
        Ok(updated)
    }

    pub fn get_user_profile(&self, user_id: UserId) -> Result<Option<UserProfile>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let users = read_txn.open_table(USERS_TABLE)?;
        let Some(raw) = users.get(user_id)? else {
            return Ok(None);
        };
        let stored: StoredUser = postcard::from_bytes(raw.value())?;
        Ok(Some(stored.to_profile(false)))
    }

    pub fn update_status(
        &self,
        user_id: UserId,
        status_line: &str,
    ) -> Result<UserProfile, StorageError> {
        let clean: String = status_line
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_STATUS_LINE_LEN)
            .collect();
        self.update_user(user_id, |u| u.status_line = clean)
    }

    pub fn set_presence_status(
        &self,
        user_id: UserId,
        presence: PresenceStatus,
    ) -> Result<UserProfile, StorageError> {
        self.update_user(user_id, |u| u.presence = presence)
    }

    fn update_user<F>(&self, user_id: UserId, mutate: F) -> Result<UserProfile, StorageError>
    where
        F: FnOnce(&mut StoredUser),
    {
        let write_txn = self.db.begin_write()?;
        let updated = {
            let mut users = write_txn.open_table(USERS_TABLE)?;
            let raw = users
                .get(user_id)?
                .ok_or_else(|| StorageError::Validation("User not found.".into()))?;
            let mut stored: StoredUser = postcard::from_bytes(raw.value())?;
            drop(raw);
            mutate(&mut stored);
            let bytes = encode_row(&stored)?;
            users.insert(user_id, bytes.as_slice())?;
            stored.to_profile(true)
        };
        write_txn.commit()?;
        Ok(updated)
    }

    pub fn get_bundle(&self, user_id: UserId) -> Result<Option<UserPublicBundle>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let bundles = read_txn.open_table(USER_BUNDLES_TABLE)?;
        let Some(raw) = bundles.get(user_id)? else {
            return Ok(None);
        };
        Ok(Some(postcard::from_bytes(raw.value())?))
    }

    pub fn list_all_users(&self) -> Result<Vec<UserProfile>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let users = read_txn.open_table(USERS_TABLE)?;
        let banned = read_txn.open_table(BANNED_USERS_TABLE)?;
        let mut out = Vec::new();
        for entry in users.iter()? {
            let (uid, val) = entry?;
            if banned.get(uid.value())?.is_some() {
                continue;
            }
            let stored: StoredUser = postcard::from_bytes(val.value())?;
            out.push(stored.to_profile(false));
        }
        out.truncate(MAX_SNAPSHOT_USERS);
        Ok(out)
    }

    pub fn list_all_bundles(&self) -> Result<Vec<UserPublicBundle>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let bundles = read_txn.open_table(USER_BUNDLES_TABLE)?;
        let mut out = Vec::new();
        for entry in bundles.iter()? {
            let (_, val) = entry?;
            out.push(postcard::from_bytes(val.value())?);
        }
        Ok(out)
    }

    /// Returns at most `max_len` (<= `MAX_SNAPSHOT_USERS`) bundles: all active members first with
    /// full prekeys, then most recently banned accounts stripped of `signed_prekey` for historical
    /// signature verification without blowing `AuthOk` wire bounds.
    pub fn list_snapshot_bundles(
        &self,
        max_len: usize,
    ) -> Result<Vec<UserPublicBundle>, StorageError> {
        let cap = max_len.min(MAX_SNAPSHOT_USERS);
        let read_txn = self.db.begin_read()?;
        let users = read_txn.open_table(USERS_TABLE)?;
        let banned = read_txn.open_table(BANNED_USERS_TABLE)?;
        let bundles = read_txn.open_table(USER_BUNDLES_TABLE)?;

        let mut active = Vec::new();
        let mut banned_entries: Vec<(u64, UserId)> = Vec::new();
        for entry in users.iter()? {
            let (uid_g, _) = entry?;
            let uid = uid_g.value();
            if let Some(ban_raw) = banned.get(uid)? {
                let rec: StoredBanRecord = postcard::from_bytes(ban_raw.value())?;
                banned_entries.push((rec.banned_at_ms, uid));
            } else if let Some(b_raw) = bundles.get(uid)? {
                active.push(postcard::from_bytes::<UserPublicBundle>(b_raw.value())?);
            }
        }
        active.truncate(cap);
        let rem = cap.saturating_sub(active.len());
        if rem > 0 {
            banned_entries.sort_by(|a, b| b.cmp(a));
            for (_, uid) in banned_entries.into_iter().take(rem) {
                if let Some(b_raw) = bundles.get(uid)? {
                    let mut b: UserPublicBundle = postcard::from_bytes(b_raw.value())?;
                    b.signed_prekey = None;
                    active.push(b);
                }
            }
        }
        active.truncate(cap);
        Ok(active)
    }

    /// Revokes all active session tokens for a user in O(k) via `USER_SESSIONS_TABLE` range scan.
    pub fn revoke_user_sessions(&self, target_user_id: UserId) -> Result<(), StorageError> {
        let write_txn = self.db.begin_write()?;
        {
            let mut sessions = write_txn.open_table(SESSIONS_TABLE)?;
            let mut user_sessions = write_txn.open_table(USER_SESSIONS_TABLE)?;
            let digests: Vec<[u8; 32]> = user_sessions
                .range((target_user_id, &[0u8; 32])..=(target_user_id, &[0xFFu8; 32]))?
                .map(|res| res.map(|(k, _)| *k.value().1))
                .collect::<Result<Vec<_>, _>>()?;
            for digest in digests {
                user_sessions.remove((target_user_id, &digest))?;
                sessions.remove(&digest)?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }
}
