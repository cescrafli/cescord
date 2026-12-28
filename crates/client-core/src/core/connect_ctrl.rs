use crate::core::bounded_queue::client_event_channel;
use crate::core::state::{AppController, AuthTab, SessionMode};
use crate::net::{AuthRequest, ClientEvent, ConnectError, connect_client, spawn_local_server};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use zeroize::Zeroize;

const MAX_IDENTITY_BACKUP_BYTES: usize = 4096;

#[derive(Clone, Copy)]
enum LocalServerPlan {
    None,
    EnsureRunning,
    ProbeThenSpawn,
}

impl AppController {
    pub fn new(rt: Arc<Runtime>, data_root: PathBuf) -> Self {
        let (event_tx, event_rx) = client_event_channel();
        let trust_store = crate::store::TofuTrustStore::open(&data_root.join("client"))
            .ok()
            .map(Arc::new);
        let saved_session = trust_store
            .as_ref()
            .and_then(|s| s.load_last_session().ok().flatten());

        let (auth_tab, server_addr_input, username_input) =
            if let Some((ref saved, _)) = saved_session {
                (
                    AuthTab::Login,
                    saved.server_addr.clone(),
                    saved.username.clone(),
                )
            } else {
                (AuthTab::Register, "127.0.0.1:4242".into(), "cescr".into())
            };

        Self {
            rt,
            data_root,
            trust_store,
            local_server: None,
            event_tx,
            event_rx,
            wakeup: Arc::new(StdRwLock::new(None)),
            auth_tab,
            server_addr_input,
            username_input,
            display_name_input: "Quantum Duck".into(),
            password_input: String::new(),
            password_confirm_input: String::new(),
            invite_code_input: String::new(),
            host_allow_lan: false,
            duck_color_rgb: [245, 195, 65],
            saved_session,
            banner_message: None,
            tofu_conflict: None,
            pending_session: None,
            pending_conn: None,
            pending_auth: None,
            pending_connect_task: None,
            backup_import_busy: false,
            reconnect_attempts: 0,
            next_reconnect_at: None,
            manual_disconnect: false,
            session: SessionMode::Disconnected,
        }
    }

    pub fn build_auth_request(&self) -> Result<AuthRequest, String> {
        if self.username_input.trim().is_empty() || self.password_input.is_empty() {
            return Err("Username and password are required.".into());
        }
        if matches!(self.auth_tab, AuthTab::Register)
            && self.password_input != self.password_confirm_input
        {
            return Err("Password confirmation does not match.".into());
        }
        match self.auth_tab {
            AuthTab::Login => Ok(AuthRequest::Login {
                username: self.username_input.trim().to_string(),
                password: self.password_input.clone(),
            }),
            AuthTab::Register => Ok(AuthRequest::Register {
                username: self.username_input.trim().to_string(),
                display_name: self.display_name_input.trim().to_string(),
                password: self.password_input.clone(),
                invite_code: self.invite_code_input.trim().to_string(),
                duck_color: self.duck_color_rgb,
            }),
        }
    }

    pub fn clear_password_buffers(&mut self) {
        self.password_input.zeroize();
        self.password_confirm_input.zeroize();
        self.invite_code_input.zeroize();
    }

    /// Imports an encrypted `.cescord-id` backup file into the local DPAPI vault so login succeeds on a new PC.
    pub fn import_identity_backup_file(&mut self, path: &Path) -> Result<(), String> {
        let addr = self.server_addr_input.trim().to_string();
        let uname = self.username_input.trim().to_string();
        if addr.is_empty() || uname.is_empty() || self.password_input.is_empty() {
            return Err(
                "Enter Server Address, Username, and backup Password before importing.".into(),
            );
        }
        let store = match self.trust_store.clone() {
            Some(s) => s,
            None => {
                let s = Arc::new(crate::store::TofuTrustStore::open(
                    &self.data_root.join("client"),
                )?);
                self.trust_store = Some(Arc::clone(&s));
                s
            }
        };
        let bytes = crate::core::transfer_ctrl::read_bounded_attachment_file(
            path,
            MAX_IDENTITY_BACKUP_BYTES,
        )?;
        let fp = store.get_pinned(&addr).ok().flatten();
        store.import_identity_backup_into_store(
            &addr,
            fp.as_ref(),
            &uname,
            &self.password_input,
            &bytes,
        )?;
        self.banner_message = Some((
            format!("Identity backup imported for @{uname}. You can now log in."),
            false,
        ));
        Ok(())
    }

    pub fn spawn_import_identity_backup_from_path(&mut self, path: PathBuf) {
        if self.backup_import_busy {
            return;
        }
        let addr = self.server_addr_input.trim().to_string();
        let uname = self.username_input.trim().to_string();
        if addr.is_empty() || uname.is_empty() || self.password_input.is_empty() {
            self.banner_message = Some((
                "Enter Server Address, Username, and backup Password before importing.".into(),
                true,
            ));
            return;
        }
        let pw = zeroize::Zeroizing::new(self.password_input.clone());
        let data_root = self.data_root.clone();
        let store_opt = self.trust_store.clone();
        let tx = self.event_tx.clone();
        let wakeup = Arc::clone(&self.wakeup);
        self.backup_import_busy = true;
        self.rt.spawn_blocking(move || {
            let res = (|| -> Result<(String, Arc<crate::store::TofuTrustStore>), String> {
                let store = match store_opt {
                    Some(s) => s,
                    None => Arc::new(crate::store::TofuTrustStore::open(
                        &data_root.join("client"),
                    )?),
                };
                let bytes = crate::core::transfer_ctrl::read_bounded_attachment_file(
                    &path,
                    MAX_IDENTITY_BACKUP_BYTES,
                )?;
                let fp = store.get_pinned(&addr).ok().flatten();
                store.import_identity_backup_into_store(&addr, fp.as_ref(), &uname, &pw, &bytes)?;
                Ok((
                    format!("Identity backup imported for @{uname}. You can now log in."),
                    store,
                ))
            })();
            let (message, is_err, store) = match res {
                Ok((ok_msg, st)) => (ok_msg, false, Some(st)),
                Err(err_msg) => (err_msg, true, None),
            };
            let _ = tx.send_priority(crate::net::ClientEvent::AuthNotice {
                message,
                is_err,
                store,
            });
            crate::notify_wakeup_slot(&wakeup);
        });
    }

    fn spawn_connect_worker(
        &mut self,
        initial_addr: String,
        auth: AuthRequest,
        expected_override_fp: Option<[u8; 32]>,
        local_plan: LocalServerPlan,
    ) {
        self.manual_disconnect = false;
        self.next_reconnect_at = None;
        if let Some(prev) = self.pending_connect_task.take() {
            prev.abort();
        }
        self.banner_message = None;
        self.tofu_conflict = None;
        self.pending_conn = None;
        self.pending_session = None;
        self.pending_auth = Some(auth.clone());
        self.server_addr_input = initial_addr.clone();
        self.session = SessionMode::Connecting(initial_addr.clone());

        let tx = self.event_tx.clone();
        let store = self.trust_store.clone();
        let data_root = self.data_root.clone();
        let wakeup = Arc::clone(&self.wakeup);
        let allow_lan = self.host_allow_lan;

        let handle = self.rt.spawn(async move {
            let mut target_addr = initial_addr;
            let should_spawn = match local_plan {
                LocalServerPlan::None => false,
                LocalServerPlan::EnsureRunning => true,
                LocalServerPlan::ProbeThenSpawn => !tokio::time::timeout(
                    Duration::from_millis(250),
                    tokio::net::TcpStream::connect(&target_addr),
                )
                .await
                .is_ok_and(|r| r.is_ok()),
            };

            let local_store = if let Some(s) = store {
                Some(s)
            } else {
                let client_dir = data_root.join("client");
                tokio::task::spawn_blocking(move || {
                    crate::store::TofuTrustStore::open(&client_dir).ok()
                })
                .await
                .ok()
                .flatten()
                .map(Arc::new)
            };

            if should_spawn {
                let sdir = data_root.join("server");
                match tokio::task::spawn_blocking(move || {
                    spawn_local_server(&sdir, "CesCord HQ", allow_lan)
                })
                .await
                {
                    Ok(Ok(proc)) => {
                        target_addr = proc.tcp_addr.clone();
                        if let (Some(fp), Some(st)) =
                            (proc.expected_fingerprint, local_store.as_ref())
                        {
                            let st_c = Arc::clone(st);
                            let addr_c = target_addr.clone();
                            let _ =
                                tokio::task::spawn_blocking(move || st_c.pin(&addr_c, &fp)).await;
                        }
                        let _ = tx.send_priority(ClientEvent::LocalServerStarted(Box::new(proc)));
                    }
                    Ok(Err(e)) => {
                        let _ = tx.send_priority(ClientEvent::Disconnected(format!(
                            "Failed to start local server: {e}"
                        )));
                        crate::notify_wakeup_slot(&wakeup);
                        return;
                    }
                    Err(e) => {
                        let _ = tx.send_priority(ClientEvent::Disconnected(format!(
                            "Failed to join local server worker: {e}"
                        )));
                        crate::notify_wakeup_slot(&wakeup);
                        return;
                    }
                }
            }

            match connect_client(
                &target_addr,
                auth,
                local_store,
                expected_override_fp,
                tx.clone(),
                Some(Arc::clone(&wakeup)),
            )
            .await
            {
                Ok(_) | Err(ConnectError::AuthRejected(_)) => {}
                Err(ConnectError::Other(err)) => {
                    let _ = tx.send_priority(ClientEvent::Disconnected(err));
                }
            }
            crate::notify_wakeup_slot(&wakeup);
        });
        self.pending_connect_task = Some(handle);
    }

    /// Starts or reuses the managed local server asynchronously without stalling the GUI thread.
    pub fn start_local_server_and_connect(&mut self) {
        self.reconnect_attempts = 0;
        let auth = match self.build_auth_request() {
            Ok(a) => a,
            Err(e) => {
                self.banner_message = Some((e, true));
                return;
            }
        };
        if let Some(ref proc) = self.local_server
            && proc.allow_lan == self.host_allow_lan
        {
            let addr = proc.tcp_addr.clone();
            self.spawn_connect_worker(addr, auth, None, LocalServerPlan::None);
        } else {
            // Restart managed local server if the user toggled `host_allow_lan`.
            self.local_server = None;
            self.spawn_connect_worker(
                "127.0.0.1:4242".into(),
                auth,
                None,
                LocalServerPlan::EnsureRunning,
            );
        }
    }

    pub fn quick_resume_saved_session(&mut self, host_local_first: bool) {
        self.reconnect_attempts = 0;
        let Some((saved, tok)) = self.saved_session.clone() else {
            return;
        };
        let auth = AuthRequest::LoginWithToken {
            username: saved.username.clone(),
            token: tok,
        };
        let plan = if host_local_first
            && self.local_server.is_none()
            && saved.server_addr.starts_with("127.0.0.1:")
        {
            LocalServerPlan::ProbeThenSpawn
        } else {
            LocalServerPlan::None
        };
        self.spawn_connect_worker(saved.server_addr, auth, None, plan);
    }

    pub fn begin_connect_to_addr(
        &mut self,
        addr: String,
        auth: AuthRequest,
        expected_override_fp: Option<[u8; 32]>,
    ) {
        self.reconnect_attempts = 0;
        let clean = addr.trim().to_string();
        if clean.is_empty() {
            self.banner_message = Some(("Server address cannot be empty.".into(), true));
            return;
        }
        self.server_addr_input = clean.clone();
        self.spawn_connect_worker(clean, auth, expected_override_fp, LocalServerPlan::None);
    }

    pub fn begin_connect(&mut self, auth: AuthRequest, expected_override_fp: Option<[u8; 32]>) {
        let addr = self.server_addr_input.clone();
        self.begin_connect_to_addr(addr, auth, expected_override_fp);
    }

    pub fn logout(&mut self) {
        self.manual_disconnect = true;
        self.reconnect_attempts = 0;
        self.next_reconnect_at = None;
        self.clear_password_buffers();
        self.pending_auth = None;
        self.pending_session = None;
        self.tofu_conflict = None;
        if let Some(prev) = self.pending_connect_task.take() {
            prev.abort();
        }
        if let Some(ref store) = self.trust_store {
            let _ = store.clear_last_session();
        }
        self.saved_session = None;
        self.pending_conn = None;
        self.session = SessionMode::Disconnected;
    }

    pub fn poll_reconnect(&mut self) {
        let Some(at) = self.next_reconnect_at else {
            return;
        };
        if Instant::now() < at || !matches!(self.session, SessionMode::Disconnected) {
            return;
        }
        self.next_reconnect_at = None;
        if let Some((saved, tok)) = self.saved_session.clone() {
            self.server_addr_input = saved.server_addr.clone();
            self.spawn_connect_worker(
                saved.server_addr,
                AuthRequest::LoginWithToken {
                    username: saved.username,
                    token: tok,
                },
                None,
                LocalServerPlan::None,
            );
        }
    }
}
