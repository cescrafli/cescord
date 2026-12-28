#![allow(dead_code)]

use cescord_client_core::core::ActiveSession;
use cescord_client_core::core::ClientEventReceiver;
use cescord_client_core::core::state::{AppController, AuthTab, DecodedImageReady, SessionMode};
use cescord_client_core::net::ClientEvent;
use cescord_proto::{ControlServerFrame, PublicIdentityKeys, SignedPrekeyBundle, UserId};
use cescord_server::ServerConfig;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Runtime;

pub fn make_runtime() -> Arc<Runtime> {
    Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    )
}

pub fn test_server_cfg(data_dir: PathBuf, name: &str) -> ServerConfig {
    ServerConfig::local_default(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        data_dir,
        name.into(),
    )
}

pub async fn recv_server_frame<F>(rx: &mut ClientEventReceiver, mut pred: F) -> ControlServerFrame
where
    F: FnMut(&ControlServerFrame) -> bool,
{
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ev = rx.recv().await.expect("event channel closed unexpectedly");
            if let ClientEvent::Server(frame) = ev
                && pred(&frame)
            {
                return frame;
            }
        }
    })
    .await
    .expect("timed out waiting for expected ControlServerFrame")
}

pub async fn pump_until<F>(ctrl: &mut AppController, mut pred: F) -> Vec<DecodedImageReady>
where
    F: FnMut(&AppController) -> bool,
{
    let mut collected_imgs = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < deadline {
        let (imgs, _) = ctrl.process_events();
        collected_imgs.extend(imgs);
        if pred(ctrl) {
            return collected_imgs;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let state_desc = match &ctrl.session {
        SessionMode::Disconnected => format!("Disconnected banner={:?}", ctrl.banner_message),
        SessionMode::Connecting(s) => format!("Connecting({s})"),
        SessionMode::Connected(s) => format!(
            "Connected(uid={}, ep2={:?}, roster2={:?}, known={:?}, inflight={:?}, pending={:?}, eq_alerts={:?}, banner={:?})",
            s.me.id,
            s.e2ee.keyring.active_epoch(2),
            s.e2ee
                .epoch_rosters
                .get(&(2, s.e2ee.keyring.active_epoch(2))),
            s.e2ee.known_server_epochs,
            s.e2ee.epoch_proposal_inflight.keys().collect::<Vec<_>>(),
            s.e2ee.pending_epochs.keys().collect::<Vec<_>>(),
            s.moderation.equivocation_alerts,
            ctrl.banner_message
        ),
    };
    panic!("pump_until timed out waiting for condition: {state_desc}");
}

pub fn temp_test_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "cescord_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn peer_recipient(
    sess: &ActiveSession,
    uid: UserId,
) -> (UserId, PublicIdentityKeys, SignedPrekeyBundle) {
    if uid == sess.me.id {
        (
            uid,
            sess.user_identity.public_keys(),
            sess.e2ee
                .active_prekey
                .clone()
                .expect("connected session must have active_prekey"),
        )
    } else {
        (
            uid,
            sess.e2ee.peer_trust.get_verified_keys(uid).unwrap().clone(),
            sess.e2ee
                .peer_trust
                .get_verified_prekey(uid)
                .unwrap()
                .clone(),
        )
    }
}

pub async fn register_controller(
    rt: &Arc<Runtime>,
    dir: PathBuf,
    addr: &str,
    username: &str,
    display_name: &str,
    password: &str,
    invite_code: Option<&str>,
) -> AppController {
    let mut app = AppController::new(Arc::clone(rt), dir);
    app.server_addr_input = addr.into();
    app.auth_tab = AuthTab::Register;
    app.username_input = username.into();
    app.display_name_input = display_name.into();
    app.password_input = password.into();
    app.password_confirm_input = password.into();
    if let Some(code) = invite_code {
        app.invite_code_input = code.into();
    }
    let req = app.build_auth_request().unwrap();
    app.begin_connect(req, None);
    pump_until(&mut app, |a| matches!(a.session, SessionMode::Connected(_))).await;
    app
}
