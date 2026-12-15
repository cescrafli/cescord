use crate::storage::schema::{
    SESSIONS_TABLE, StoredSession, StoredUser, USER_BUNDLES_TABLE, USERNAMES_TABLE, USERS_TABLE,
    alloc_id, now_unix_ms,
};
use cescord_crypto::auth::{
    hash_password, random_bytes, token_digest, verify_auth_proof, verify_password,
};
use cescord_crypto::identity::validate_public_identity_keys;
use cescord_proto::{
    AuthProof, PresenceStatus, PublicIdentityKeys, Role, UserId, UserProfile, UserPublicBundle,
};
use redb::{Database, ReadableDatabase, ReadableTable};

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
            || clean_user.len() > 24
            || !clean_user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err("Username harus 2-24 karakter (huruf, angka, _, -).".into());
        }
        validate_public_identity_keys(public_keys)?;
        let context = format!("register:{}", clean_user.to_ascii_lowercase());
        verify_auth_proof(public_keys, transcript_hash, &context, auth_proof)?;

        let lower = clean_user.to_ascii_lowercase();
        let clean_disp = if display_name.trim().is_empty() {
            clean_user.to_string()
        } else {
            display_name.trim().chars().take(32).collect()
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
                .insert(user_id, postcard::to_allocvec(&stored).unwrap().as_slice())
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
                .insert(user_id, postcard::to_allocvec(&bundle).unwrap().as_slice())
                .map_err(|e| e.to_string())?;
            let mut sessions = write_txn
                .open_table(SESSIONS_TABLE)
                .map_err(|e| e.to_string())?;
            let sess = StoredSession {
                user_id,
                expires_unix_ms: expires,
            };
            sessions
                .insert(&t_digest, postcard::to_allocvec(&sess).unwrap().as_slice())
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
        let lower = username.trim().to_ascii_lowercase();
        let read_txn = self.db.begin_read().map_err(|e| e.to_string())?;
        let usernames = read_txn
            .open_table(USERNAMES_TABLE)
            .map_err(|e| e.to_string())?;
        let user_id = usernames
            .get(lower.as_str())
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Username atau password salah.".to_string())?
            .value();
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

        let context = format!("login:{lower}");
        verify_auth_proof(&bundle.keys, transcript_hash, &context, auth_proof).map_err(|e| {
            format!("Verifikasi kunci identitas Ed25519+ML-DSA-65 user gagal saat login: {e}")
        })?;

        let token = random_bytes::<32>()?;
        let t_digest = token_digest(&token);
        let sess = StoredSession {
            user_id,
            expires_unix_ms: now_unix_ms().saturating_add(30 * 24 * 3600 * 1000),
        };
        let write_txn = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut sessions = write_txn
                .open_table(SESSIONS_TABLE)
                .map_err(|e| e.to_string())?;
            sessions
                .insert(&t_digest, postcard::to_allocvec(&sess).unwrap().as_slice())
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
        if sess.expires_unix_ms < now_unix_ms() {
            return Err("Sesi sudah kedaluwarsa. Silakan login ulang.".into());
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

    pub fn update_status(&self, user_id: UserId, status_line: &str) -> Result<UserProfile, String> {
        let clean: String = status_line.trim().chars().take(64).collect();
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
            users
                .insert(user_id, postcard::to_allocvec(&stored).unwrap().as_slice())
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
        let mut out = Vec::new();
        for entry in users.iter().map_err(|e| e.to_string())? {
            let (_, val) = entry.map_err(|e| e.to_string())?;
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

    /// Revokes all active session tokens for a kicked user so auto-login cannot reconnect silently.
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
