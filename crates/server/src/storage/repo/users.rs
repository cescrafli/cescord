use crate::storage::schema::{
    BANNED_USERS_TABLE, META_TABLE, SESSIONS_TABLE, StoredBanRecord, StoredSession, StoredUser,
    USER_BUNDLES_TABLE, USER_SESSIONS_TABLE, USERNAMES_TABLE, USERS_TABLE, alloc_id, encode_row,
    generate_invite_code, now_unix_ms,
};
use cescord_crypto::auth::{
    hash_password, random_bytes, token_digest, verify_auth_proof, verify_password,
};
use cescord_crypto::identity::{validate_public_identity_keys, verify_signed_prekey};
use cescord_proto::{
    AuthProof, BannedUserInfo, MAX_DISPLAY_NAME_LEN, MAX_INVITE_CODE_LEN, MAX_MEMBERS_PER_EPOCH,
    MAX_PASSWORD_LEN, MAX_REASON_LEN, MAX_STATUS_LINE_LEN, MAX_USERNAME_LEN, PresenceStatus,
    PublicIdentityKeys, Role, SecretToken, SignedPrekeyBundle, UserId, UserProfile,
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
    ) -> Result<(UserProfile, SecretToken, UserPublicBundle), String> {
        let clean_user = username.trim();
        if clean_user.len() < 2
            || clean_user.len() > MAX_USERNAME_LEN
            || !clean_user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(format!(
                "Username must be 2-{MAX_USERNAME_LEN} characters (letters, digits, _, -)."
            ));
        }
        if password.chars().count() < 6 || password.len() > MAX_PASSWORD_LEN {
            return Err(format!("Password must be 6-{MAX_PASSWORD_LEN} characters."));
        }
        if invite_code.len() > MAX_INVITE_CODE_LEN {
            return Err("Invite code exceeds maximum length.".into());
        }

        let lower = clean_user.to_ascii_lowercase();
        {
            let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
            let users_tbl = read_txn
                .open_table(USERS_TABLE)
                .map_err(|e| e.to_string())?;
            let banned_tbl = read_txn
                .open_table(BANNED_USERS_TABLE)
                .map_err(|e| e.to_string())?;
            let total_users = users_tbl.len().map_err(|e| e.to_string())?;
            let banned_count = banned_tbl.len().map_err(|e| e.to_string())?;
            if total_users.saturating_sub(banned_count) >= MAX_MEMBERS_PER_EPOCH as u64 {
                return Err(format!(
                    "Server reached maximum capacity of {MAX_MEMBERS_PER_EPOCH} active members."
                ));
            }
            if total_users > 0 && !allow_open_registration {
                let meta = read_txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
                let stored = meta
                    .get("invite_code")
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "Server invite code is not configured.".to_string())?;
                if !invite_code_matches(invite_code, stored.value()) {
                    return Err("Invalid or empty server invite code.".into());
                }
            }
            let usernames = read_txn
                .open_table(USERNAMES_TABLE)
                .map_err(|e| e.to_string())?;
            if usernames
                .get(lower.as_str())
                .map_err(|e| e.to_string())?
                .is_some()
            {
                return Err("Username is already taken.".into());
            }
        }

        validate_public_identity_keys(public_keys).map_err(|e| e.to_string())?;
        verify_signed_prekey(public_keys, signed_prekey).map_err(|e| e.to_string())?;
        let context = format!("register:{lower}");
        verify_auth_proof(public_keys, transcript_hash, &context, auth_proof)
            .map_err(|e| e.to_string())?;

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
        let password_phc = hash_password(password).map_err(|e| e.to_string())?;
        let token = SecretToken::new(random_bytes::<32>().map_err(|e| e.to_string())?);
        let t_digest = token_digest(token.as_bytes());
        let expires = now_unix_ms().saturating_add(30 * 24 * 3600 * 1000);

        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let user_id = {
            let users_ro = write_txn
                .open_table(USERS_TABLE)
                .map_err(|e| e.to_string())?;
            let banned_ro = write_txn
                .open_table(BANNED_USERS_TABLE)
                .map_err(|e| e.to_string())?;
            let total_users = users_ro.len().map_err(|e| e.to_string())?;
            let banned_count = banned_ro.len().map_err(|e| e.to_string())?;
            drop(users_ro);
            drop(banned_ro);

            if total_users.saturating_sub(banned_count) >= MAX_MEMBERS_PER_EPOCH as u64 {
                return Err(format!(
                    "Server reached maximum capacity of {MAX_MEMBERS_PER_EPOCH} active members."
                ));
            }
            if total_users > 0 && !allow_open_registration {
                let meta_ro = write_txn
                    .open_table(META_TABLE)
                    .map_err(|e| e.to_string())?;
                let stored = meta_ro
                    .get("invite_code")
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "Server invite code is not configured.".to_string())?;
                if !invite_code_matches(invite_code, stored.value()) {
                    return Err("Invalid server invite code.".into());
                }
            }
            let usernames = write_txn
                .open_table(USERNAMES_TABLE)
                .map_err(|e| e.to_string())?;
            if usernames
                .get(lower.as_str())
                .map_err(|e| e.to_string())?
                .is_some()
            {
                return Err("Username is already taken.".into());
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

        {
            let mut users = write_txn
                .open_table(USERS_TABLE)
                .map_err(|e| e.to_string())?;
            users
                .insert(user_id, encode_row(&stored)?.as_slice())
                .map_err(|e| e.to_string())?;
            let mut usernames = write_txn
                .open_table(USERNAMES_TABLE)
                .map_err(|e| e.to_string())?;
            usernames
                .insert(lower.as_str(), user_id)
                .map_err(|e| e.to_string())?;
            let mut bundles = write_txn
                .open_table(USER_BUNDLES_TABLE)
                .map_err(|e| e.to_string())?;
            bundles
                .insert(user_id, encode_row(&bundle)?.as_slice())
                .map_err(|e| e.to_string())?;
            let mut sessions = write_txn
                .open_table(SESSIONS_TABLE)
                .map_err(|e| e.to_string())?;
            let sess = StoredSession {
                user_id,
                expires_unix_ms: expires,
            };
            sessions
                .insert(&t_digest, encode_row(&sess)?.as_slice())
                .map_err(|e| e.to_string())?;
            let mut user_sessions = write_txn
                .open_table(USER_SESSIONS_TABLE)
                .map_err(|e| e.to_string())?;
            user_sessions
                .insert((user_id, &t_digest), ())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok((stored.to_profile(true), token, bundle))
    }

    pub fn login_password_signed(
        &self,
        username: &str,
        password: &str,
        transcript_hash: &[u8; 32],
        auth_proof: &AuthProof,
    ) -> Result<(UserProfile, SecretToken), String> {
        if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
            return Err("Invalid username or password.".into());
        }
        let lower = username.trim().to_ascii_lowercase();
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let usernames = read_txn
            .open_table(USERNAMES_TABLE)
            .map_err(|e| e.to_string())?;
        let Some(uid_guard) = usernames.get(lower.as_str()).map_err(|e| e.to_string())? else {
            drop(usernames);
            drop(read_txn);
            let _ = verify_password(password, dummy_argon2_phc());
            return Err("Invalid username or password.".into());
        };
        let user_id = uid_guard.value();
        drop(uid_guard);

        let banned = read_txn
            .open_table(BANNED_USERS_TABLE)
            .map_err(|e| e.to_string())?;
        let is_user_banned = banned.get(user_id).map_err(|e| e.to_string())?.is_some();

        let users = read_txn
            .open_table(USERS_TABLE)
            .map_err(|e| e.to_string())?;
        let stored: StoredUser = postcard::from_bytes(
            users
                .get(user_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "User record not found.".to_string())?
                .value(),
        )
        .map_err(|e| e.to_string())?;

        let bundles = read_txn
            .open_table(USER_BUNDLES_TABLE)
            .map_err(|e| e.to_string())?;
        let bundle: UserPublicBundle = postcard::from_bytes(
            bundles
                .get(user_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "User public E2EE key bundle not registered.".to_string())?
                .value(),
        )
        .map_err(|e| e.to_string())?;
        drop(read_txn);

        let context = format!("login:{lower}");
        let pw_ok = verify_password(password, &stored.password_phc);
        let proof_ok =
            verify_auth_proof(&bundle.keys, transcript_hash, &context, auth_proof).is_ok();
        if !pw_ok || !proof_ok {
            return Err("Invalid username, password, or identity proof.".into());
        }
        if is_user_banned {
            return Err("Your account has been kicked and banned from this server.".into());
        }

        let now = now_unix_ms();
        let token = SecretToken::new(random_bytes::<32>().map_err(|e| e.to_string())?);
        let t_digest = token_digest(token.as_bytes());
        let sess = StoredSession {
            user_id,
            expires_unix_ms: now.saturating_add(30 * 24 * 3600 * 1000),
        };
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut sessions = write_txn
                .open_table(SESSIONS_TABLE)
                .map_err(|e| e.to_string())?;
            sessions
                .insert(&t_digest, encode_row(&sess)?.as_slice())
                .map_err(|e| e.to_string())?;
            let mut user_sessions = write_txn
                .open_table(USER_SESSIONS_TABLE)
                .map_err(|e| e.to_string())?;
            user_sessions
                .insert((user_id, &t_digest), ())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok((stored.to_profile(true), token))
    }

    pub fn gc_expired_sessions(&self) -> Result<usize, String> {
        let now = now_unix_ms();
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let removed_count = {
            let mut sessions = write_txn
                .open_table(SESSIONS_TABLE)
                .map_err(|e| e.to_string())?;
            let mut user_sessions = write_txn
                .open_table(USER_SESSIONS_TABLE)
                .map_err(|e| e.to_string())?;
            let expired: Vec<(u64, [u8; 32])> = sessions
                .iter()
                .map_err(|e| e.to_string())?
                .filter_map(|e| {
                    let (k, v) = e.ok()?;
                    let s: StoredSession = postcard::from_bytes(v.value()).ok()?;
                    (s.expires_unix_ms < now).then_some((s.user_id, *k.value()))
                })
                .collect();
            let cnt = expired.len();
            for (uid, ek) in expired {
                let _ = sessions.remove(&ek);
                let _ = user_sessions.remove((uid, &ek));
            }
            cnt
        };
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(removed_count)
    }

    pub fn login_token_signed(
        &self,
        token: &[u8; 32],
        transcript_hash: &[u8; 32],
        auth_proof: &AuthProof,
    ) -> Result<UserProfile, String> {
        let t_digest = token_digest(token);
        let now = now_unix_ms();
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let sessions = read_txn
            .open_table(SESSIONS_TABLE)
            .map_err(|e| e.to_string())?;
        let raw_sess = sessions
            .get(&t_digest)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Session is invalid or expired.".to_string())?;
        let sess: StoredSession =
            postcard::from_bytes(raw_sess.value()).map_err(|e| e.to_string())?;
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
            return Err("Session has expired. Please log in again.".into());
        }

        let banned = read_txn
            .open_table(BANNED_USERS_TABLE)
            .map_err(|e| e.to_string())?;
        if banned
            .get(sess.user_id)
            .map_err(|e| e.to_string())?
            .is_some()
        {
            return Err("Your account has been kicked and banned from this server.".into());
        }

        let users = read_txn
            .open_table(USERS_TABLE)
            .map_err(|e| e.to_string())?;
        let raw_user = users
            .get(sess.user_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Account no longer exists.".to_string())?;
        let stored: StoredUser =
            postcard::from_bytes(raw_user.value()).map_err(|e| e.to_string())?;

        let bundles = read_txn
            .open_table(USER_BUNDLES_TABLE)
            .map_err(|e| e.to_string())?;
        let bundle: UserPublicBundle = postcard::from_bytes(
            bundles
                .get(sess.user_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "User public E2EE key bundle not registered.".to_string())?
                .value(),
        )
        .map_err(|e| e.to_string())?;

        let context = format!("token:{}", stored.username.to_ascii_lowercase());
        verify_auth_proof(&bundle.keys, transcript_hash, &context, auth_proof)
            .map_err(|e| e.to_string())?;
        Ok(stored.to_profile(true))
    }

    pub fn ban_user(
        &self,
        target_user_id: UserId,
        actor_name: &str,
        reason: &str,
    ) -> Result<(), String> {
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
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut banned = write_txn
                .open_table(BANNED_USERS_TABLE)
                .map_err(|e| e.to_string())?;
            banned
                .insert(target_user_id, bytes.as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn unban_user(&self, target_user_id: UserId) -> Result<(), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let existed = {
            let users_ro = write_txn
                .open_table(USERS_TABLE)
                .map_err(|e| e.to_string())?;
            let mut banned = write_txn
                .open_table(BANNED_USERS_TABLE)
                .map_err(|e| e.to_string())?;
            if banned
                .get(target_user_id)
                .map_err(|e| e.to_string())?
                .is_none()
            {
                false
            } else {
                let total_users = users_ro.len().map_err(|e| e.to_string())?;
                let banned_count = banned.len().map_err(|e| e.to_string())?;
                if total_users.saturating_sub(banned_count) >= MAX_MEMBERS_PER_EPOCH as u64 {
                    return Err(format!(
                        "Cannot unban user because active member count reached {MAX_MEMBERS_PER_EPOCH}."
                    ));
                }
                banned
                    .remove(target_user_id)
                    .map_err(|e| e.to_string())?
                    .is_some()
            }
        };
        if !existed {
            return Err("That user is not currently banned.".into());
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_banned_users(&self) -> Result<Vec<BannedUserInfo>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let banned = read_txn
            .open_table(BANNED_USERS_TABLE)
            .map_err(|e| e.to_string())?;
        let users = read_txn
            .open_table(USERS_TABLE)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for entry in banned.iter().map_err(|e| e.to_string())? {
            let (uid_g, val) = entry.map_err(|e| e.to_string())?;
            let rec: StoredBanRecord =
                postcard::from_bytes(val.value()).map_err(|e| e.to_string())?;
            let (username, display_name) = if let Some(raw_u) =
                users.get(uid_g.value()).map_err(|e| e.to_string())?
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
        Ok(out)
    }

    pub fn get_invite_code(&self) -> Result<String, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let meta = read_txn.open_table(META_TABLE).map_err(|e| e.to_string())?;
        let g = meta
            .get("invite_code")
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Invite code is not set.".to_string())?;
        std::str::from_utf8(g.value())
            .map(|s| s.to_string())
            .map_err(|_| "Corrupted invite code encoding.".to_string())
    }

    pub fn set_invite_code(&self, code: &str) -> Result<(), String> {
        let clean = code.trim();
        if clean.is_empty() || clean.len() > MAX_INVITE_CODE_LEN {
            return Err("Invalid invite code length (1..=64).".into());
        }
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| e.to_string())?;
            meta.insert("invite_code", clean.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn rotate_invite_code(&self) -> Result<String, String> {
        let new_code = generate_invite_code()?;
        self.set_invite_code(&new_code)?;
        Ok(new_code)
    }

    pub fn update_signed_prekey(
        &self,
        user_id: UserId,
        spk: SignedPrekeyBundle,
    ) -> Result<UserPublicBundle, String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let updated = {
            let mut bundles = write_txn
                .open_table(USER_BUNDLES_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = bundles
                .get(user_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "User identity bundle not found.".to_string())?;
            let mut bundle: UserPublicBundle =
                postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
            drop(raw);

            verify_signed_prekey(&bundle.keys, &spk).map_err(|e| e.to_string())?;
            if let Some(ref prev) = bundle.signed_prekey
                && spk.prekey_id <= prev.prekey_id
            {
                return Err("New SignedPrekey must have a strictly higher prekey_id.".into());
            }
            bundle.signed_prekey = Some(spk);
            bundle.key_version = bundle.key_version.saturating_add(1);
            bundles
                .insert(user_id, encode_row(&bundle)?.as_slice())
                .map_err(|e| e.to_string())?;
            bundle
        };
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(updated)
    }

    pub fn is_banned(&self, user_id: UserId) -> Result<bool, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let banned = read_txn
            .open_table(BANNED_USERS_TABLE)
            .map_err(|e| e.to_string())?;
        Ok(banned.get(user_id).map_err(|e| e.to_string())?.is_some())
    }

    pub fn set_user_role(&self, target_user_id: UserId, role: Role) -> Result<UserProfile, String> {
        self.update_user(target_user_id, |u| u.role = role)
    }

    pub fn get_user_profile(&self, user_id: UserId) -> Result<Option<UserProfile>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let users = read_txn
            .open_table(USERS_TABLE)
            .map_err(|e| e.to_string())?;
        let Some(raw) = users.get(user_id).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let stored: StoredUser = postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
        Ok(Some(stored.to_profile(false)))
    }

    pub fn update_status(&self, user_id: UserId, status_line: &str) -> Result<UserProfile, String> {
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
    ) -> Result<UserProfile, String> {
        self.update_user(user_id, |u| u.presence = presence)
    }

    fn update_user<F>(&self, user_id: UserId, mutate: F) -> Result<UserProfile, String>
    where
        F: FnOnce(&mut StoredUser),
    {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let updated = {
            let mut users = write_txn
                .open_table(USERS_TABLE)
                .map_err(|e| e.to_string())?;
            let raw = users
                .get(user_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "User not found.".to_string())?;
            let mut stored: StoredUser =
                postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?;
            drop(raw);
            mutate(&mut stored);
            let bytes = encode_row(&stored)?;
            users
                .insert(user_id, bytes.as_slice())
                .map_err(|e| e.to_string())?;
            stored.to_profile(true)
        };
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(updated)
    }

    pub fn get_bundle(&self, user_id: UserId) -> Result<Option<UserPublicBundle>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let bundles = read_txn
            .open_table(USER_BUNDLES_TABLE)
            .map_err(|e| e.to_string())?;
        let Some(raw) = bundles.get(user_id).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        Ok(Some(
            postcard::from_bytes(raw.value()).map_err(|e| e.to_string())?,
        ))
    }

    pub fn list_all_users(&self) -> Result<Vec<UserProfile>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let users = read_txn
            .open_table(USERS_TABLE)
            .map_err(|e| e.to_string())?;
        let banned = read_txn
            .open_table(BANNED_USERS_TABLE)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for entry in users.iter().map_err(|e| e.to_string())? {
            let (uid, val) = entry.map_err(|e| e.to_string())?;
            if banned
                .get(uid.value())
                .map_err(|e| e.to_string())?
                .is_some()
            {
                continue;
            }
            let stored: StoredUser =
                postcard::from_bytes(val.value()).map_err(|e| e.to_string())?;
            out.push(stored.to_profile(false));
        }
        Ok(out)
    }

    pub fn list_all_bundles(&self) -> Result<Vec<UserPublicBundle>, String> {
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let bundles = read_txn
            .open_table(USER_BUNDLES_TABLE)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for entry in bundles.iter().map_err(|e| e.to_string())? {
            let (_, val) = entry.map_err(|e| e.to_string())?;
            out.push(postcard::from_bytes(val.value()).map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Revokes all active session tokens for a user in O(k) via `USER_SESSIONS_TABLE` range scan.
    pub fn revoke_user_sessions(&self, target_user_id: UserId) -> Result<(), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut sessions = write_txn
                .open_table(SESSIONS_TABLE)
                .map_err(|e| e.to_string())?;
            let mut user_sessions = write_txn
                .open_table(USER_SESSIONS_TABLE)
                .map_err(|e| e.to_string())?;
            let digests: Vec<[u8; 32]> = user_sessions
                .range((target_user_id, &[0u8; 32])..=(target_user_id, &[0xFFu8; 32]))
                .map_err(|e| e.to_string())?
                .filter_map(|res| res.ok().map(|(k, _)| *k.value().1))
                .collect();
            for digest in digests {
                let _ = user_sessions.remove((target_user_id, &digest));
                let _ = sessions.remove(&digest);
            }
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }
}
