use crate::storage::schema::{
    BANNED_USERS_TABLE, SESSIONS_TABLE, StoredBanRecord, StoredSession, StoredUser,
    USER_BUNDLES_TABLE, USERNAMES_TABLE, USERS_TABLE, alloc_id, encode_row, now_unix_ms,
};
use cescord_crypto::auth::{
    hash_password, random_bytes, token_digest, verify_auth_proof, verify_password,
};
use cescord_crypto::identity::validate_public_identity_keys;
use cescord_proto::{
    AuthProof, MAX_DISPLAY_NAME_LEN, MAX_PASSWORD_LEN, MAX_REASON_LEN, MAX_STATUS_LINE_LEN,
    MAX_USERNAME_LEN, PresenceStatus, PublicIdentityKeys, Role, UserId, UserProfile,
    UserPublicBundle,
};
use redb::{Database, ReadableDatabase, ReadableTable};
use std::sync::OnceLock;

static DUMMY_ARGON2_PHC: OnceLock<String> = OnceLock::new();

fn dummy_argon2_phc() -> &'static str {
    DUMMY_ARGON2_PHC.get_or_init(|| {
        hash_password("cescord_timing_equalizer_dummy_pw_v5")
            .unwrap_or_else(|_| "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into())
    })
}

pub struct UsersRepo<'a> {
    pub(crate) db: &'a Database,
}

impl<'a> UsersRepo<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn register_user(
        &self,
        username: &str,
        display_name: &str,
        password: &str,
        duck_color: [u8; 3],
        public_keys: &PublicIdentityKeys,
        transcript_hash: &[u8; 32],
        auth_proof: &AuthProof,
    ) -> Result<(UserProfile, [u8; 32], UserPublicBundle), String> {
        let clean_user = username.trim();
        if clean_user.len() < 2
            || clean_user.len() > MAX_USERNAME_LEN
            || !clean_user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(format!(
                "Username harus 2-{MAX_USERNAME_LEN} karakter (huruf, angka, _, -)."
            ));
        }
        if password.chars().count() < 6 || password.len() > MAX_PASSWORD_LEN {
            return Err(format!("Password harus 6-{MAX_PASSWORD_LEN} karakter."));
        }
        validate_public_identity_keys(public_keys)?;
        let context = format!("register:{}", clean_user.to_ascii_lowercase());
        verify_auth_proof(public_keys, transcript_hash, &context, auth_proof)?;

        let lower = clean_user.to_ascii_lowercase();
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
        let token = random_bytes::<32>()?;
        let t_digest = token_digest(&token);
        let expires = now_unix_ms().saturating_add(30 * 24 * 3600 * 1000);

        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        let user_id = {
            let usernames = write_txn
                .open_table(USERNAMES_TABLE)
                .map_err(|e| e.to_string())?;
            if usernames
                .get(lower.as_str())
                .map_err(|e| e.to_string())?
                .is_some()
            {
                return Err("Username sudah dipakai pengguna lain.".into());
            }
            alloc_id(&write_txn, "next_user_id")?
        };
        let role = if user_id == 1 {
            Role::KetuaTongkrongan
        } else {
            Role::Warga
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
    ) -> Result<(UserProfile, [u8; 32]), String> {
        if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
            return Err("Username atau password salah.".into());
        }
        let lower = username.trim().to_ascii_lowercase();
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let usernames = read_txn
            .open_table(USERNAMES_TABLE)
            .map_err(|e| e.to_string())?;
        let Some(uid_guard) = usernames.get(lower.as_str()).map_err(|e| e.to_string())? else {
            drop(usernames);
            drop(read_txn);
            // Equalize Argon2id timing against username enumeration probes.
            let _ = verify_password(password, dummy_argon2_phc());
            return Err("Username atau password salah.".into());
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
                .ok_or_else(|| "Data user tidak ditemukan.".to_string())?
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
                .ok_or_else(|| "Identitas kunci publik E2EE user belum terdaftar.".to_string())?
                .value(),
        )
        .map_err(|e| e.to_string())?;
        drop(read_txn);

        if !verify_password(password, &stored.password_phc) {
            return Err("Username atau password salah.".into());
        }
        if is_user_banned {
            return Err("Akun Anda telah dikeluarkan dan diblokir dari server ini.".into());
        }

        let context = format!("login:{lower}");
        verify_auth_proof(&bundle.keys, transcript_hash, &context, auth_proof).map_err(|e| {
            format!("Verifikasi kunci identitas Ed25519+ML-DSA-65 user gagal saat login: {e}")
        })?;

        let now = now_unix_ms();
        let token = random_bytes::<32>()?;
        let t_digest = token_digest(&token);
        let sess = StoredSession {
            user_id,
            expires_unix_ms: now.saturating_add(30 * 24 * 3600 * 1000),
        };
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut sessions = write_txn
                .open_table(SESSIONS_TABLE)
                .map_err(|e| e.to_string())?;
            let expired_keys: Vec<[u8; 32]> = sessions
                .iter()
                .map_err(|e| e.to_string())?
                .filter_map(|e| {
                    let (k, v) = e.ok()?;
                    let s: StoredSession = postcard::from_bytes(v.value()).ok()?;
                    (s.expires_unix_ms < now).then_some(*k.value())
                })
                .collect();
            for ek in expired_keys {
                let _ = sessions.remove(&ek);
            }
            sessions
                .insert(&t_digest, encode_row(&sess)?.as_slice())
                .map_err(|e| e.to_string())?;
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok((stored.to_profile(true), token))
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
            .ok_or_else(|| "Sesi tidak valid atau kedaluwarsa.".to_string())?;
        let sess: StoredSession =
            postcard::from_bytes(raw_sess.value()).map_err(|e| e.to_string())?;
        drop(raw_sess);
        if sess.expires_unix_ms < now {
            drop(sessions);
            drop(read_txn);
            if let Ok(wtx) = self.db.begin_write() {
                if let Ok(mut st) = wtx.open_table(SESSIONS_TABLE) {
                    let _ = st.remove(&t_digest);
                }
                let _ = wtx.commit();
            }
            return Err("Sesi sudah kedaluwarsa. Silakan login ulang.".into());
        }

        let banned = read_txn
            .open_table(BANNED_USERS_TABLE)
            .map_err(|e| e.to_string())?;
        if banned
            .get(sess.user_id)
            .map_err(|e| e.to_string())?
            .is_some()
        {
            return Err("Akun Anda telah dikeluarkan dan diblokir dari server ini.".into());
        }

        let users = read_txn
            .open_table(USERS_TABLE)
            .map_err(|e| e.to_string())?;
        let raw_user = users
            .get(sess.user_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Akun sudah tidak ada.".to_string())?;
        let stored: StoredUser =
            postcard::from_bytes(raw_user.value()).map_err(|e| e.to_string())?;

        let bundles = read_txn
            .open_table(USER_BUNDLES_TABLE)
            .map_err(|e| e.to_string())?;
        let bundle: UserPublicBundle = postcard::from_bytes(
            bundles
                .get(sess.user_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "Identitas kunci publik E2EE user belum terdaftar.".to_string())?
                .value(),
        )
        .map_err(|e| e.to_string())?;

        let context = format!("token:{}", stored.username.to_ascii_lowercase());
        verify_auth_proof(&bundle.keys, transcript_hash, &context, auth_proof)?;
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
            let mut banned = write_txn
                .open_table(BANNED_USERS_TABLE)
                .map_err(|e| e.to_string())?;
            banned
                .remove(target_user_id)
                .map_err(|e| e.to_string())?
                .is_some()
        };
        if !existed {
            return Err("Pengguna tersebut tidak sedang dalam daftar blokir.".into());
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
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
                .ok_or_else(|| "User tidak ditemukan.".to_string())?;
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

    /// Revokes all active session tokens for a kicked/banned user so auto-login cannot reconnect.
    pub fn revoke_user_sessions(&self, target_user_id: UserId) -> Result<(), String> {
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut sessions = write_txn
                .open_table(SESSIONS_TABLE)
                .map_err(|e| e.to_string())?;
            let to_remove: Vec<[u8; 32]> = sessions
                .iter()
                .map_err(|e| e.to_string())?
                .filter_map(|res| {
                    let (k, v) = res.ok()?;
                    let sess: StoredSession = postcard::from_bytes(v.value()).ok()?;
                    (sess.user_id == target_user_id).then_some(*k.value())
                })
                .collect();
            for key in to_remove {
                let _ = sessions.remove(&key);
            }
        }
        write_txn.commit().map_err(|e| e.to_string())?;
        Ok(())
    }
}
