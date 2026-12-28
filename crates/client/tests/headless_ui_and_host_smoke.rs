use cescord_client::ui::CesCordApp;
use cescord_client_core::audio::list_audio_devices;
use cescord_client_core::core::{
    AppController, AuthTab, DecodedImageReady, SessionMode, SettingsTab, ensure_channel_epoch,
    join_voice_channel, leave_voice_channel, save_edited_message, send_active_message,
};
use cescord_client_core::net::{AuthRequest, spawn_local_server};
use cescord_proto::{ChannelKind, ControlClientFrame, ReactionKind};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn temp_test_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("cescord_{tag}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn ensure_server_binary_built() -> PathBuf {
    static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BUILT
        .get_or_init(|| {
            let bin_name = "cescord-server.exe";
            let exe = std::env::current_exe().expect("current_exe");
            for ancestor in exe.ancestors().skip(1).take(6) {
                let candidate = ancestor.join(bin_name);
                if candidate.is_file() {
                    return candidate;
                }
            }

            let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .parent()
                .unwrap();
            let cargo_bin = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
            let status = Command::new(&cargo_bin)
                .args([
                    "build",
                    "--offline",
                    "-p",
                    "cescord-server",
                    "--bin",
                    "cescord-server",
                    "--manifest-path",
                ])
                .arg(workspace_root.join("Cargo.toml"))
                .status()
                .expect("build cescord-server binary");
            assert!(status.success(), "cargo build -p cescord-server failed");

            for ancestor in exe.ancestors().skip(1).take(6) {
                let candidate = ancestor.join(bin_name);
                if candidate.is_file() {
                    return candidate;
                }
            }
            let fallback = workspace_root.join("target").join("debug").join(bin_name);
            assert!(
                fallback.is_file(),
                "expected built server binary at {} or ancestor of {}",
                fallback.display(),
                exe.display()
            );
            fallback
        })
        .clone()
}

fn render_frames(app: &mut CesCordApp, ctx: &egui::Context, frames: usize) {
    let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::Vec2::new(1280.0, 800.0));
    for _ in 0..frames {
        let input = egui::RawInput {
            screen_rect: Some(screen),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| {
            app.render_ui(ui);
        });
        assert!(
            !out.shapes.is_empty(),
            "headless egui pass must produce rendered UI shapes"
        );
        out.textures_delta.clear();
    }
}

#[test]
fn live_local_server_subprocess_ready_and_stdin_watchdog_exit() {
    let bin = ensure_server_binary_built();

    // 1. Verify `--parent-stdin-watchdog` terminates child process automatically when parent stdin drops.
    let watchdog_dir = temp_test_dir("srv_watchdog");
    let mut cmd = Command::new(&bin);
    cmd.args([
        "--tcp",
        "127.0.0.1:0",
        "--udp",
        "127.0.0.1:0",
        "--parent-stdin-watchdog",
        "--data",
        &watchdog_dir.to_string_lossy(),
        "--name",
        "WatchdogServer",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    let mut child = cmd.spawn().expect("spawn watchdog server");
    let stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        ready_line.clear();
        let n = reader.read_line(&mut ready_line).expect("read stdout");
        if n > 0 && ready_line.starts_with("CESCORD_READY ") {
            break;
        }
        assert!(
            n > 0 && Instant::now() < deadline,
            "watchdog server failed before CESCORD_READY"
        );
    }
    drop(stdin);

    let exit_deadline = Instant::now() + Duration::from_secs(4);
    let exited_cleanly = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status.success();
        }
        if Instant::now() >= exit_deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("--parent-stdin-watchdog server did not exit after parent stdin closed");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(exited_cleanly, "watchdog exit status was non-zero");
    let _ = fs::remove_dir_all(&watchdog_dir);

    // 2. Verify `spawn_local_server` subprocess startup + metadata parsing + clean teardown.
    let host_dir = temp_test_dir("srv_host_smoke");
    let proc =
        spawn_local_server(&host_dir, "Smoke Local Host", false).expect("spawn_local_server");
    assert!(!proc.tcp_addr.is_empty());
    assert!(proc.udp_port > 0);
    assert!(proc.expected_fingerprint.is_some());
    drop(proc);
    let _ = fs::remove_dir_all(&host_dir);
}

#[test]
fn headless_egui_multi_frame_renders_all_screens_and_audio_probe() {
    let _ = ensure_server_binary_built();

    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime"),
    );

    let alice_dir = temp_test_dir("ui_alice");
    let bob_dir = temp_test_dir("ui_bob");

    let ctx = egui::Context::default();
    let mut alice_app = CesCordApp::new_headless(&ctx, Arc::clone(&rt), alice_dir.clone());
    let mut bob = AppController::new(Arc::clone(&rt), bob_dir.clone());

    // Screen 1: Auth view (Register & Login tabs + validation banner) renders cleanly.
    alice_app.controller_mut().auth_tab = AuthTab::Login;
    alice_app.controller_mut().start_local_server_and_connect();
    render_frames(&mut alice_app, &ctx, 2);
    assert!(alice_app.controller().banner_message.is_some());

    // Start live local server & register Alice + Bob via full Hybrid PQC transport handshake.
    {
        let c = alice_app.controller_mut();
        c.auth_tab = AuthTab::Register;
        c.username_input = "alice".into();
        c.display_name_input = "Alice Duck".into();
        c.password_input = "super_safe_123".into();
        c.password_confirm_input = "super_safe_123".into();
        c.banner_message = None;
        c.start_local_server_and_connect();
    }

    let srv_addr = {
        let srv_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            render_frames(&mut alice_app, &ctx, 1);
            if let Some(ref srv) = alice_app.controller().local_server {
                break srv.tcp_addr.clone();
            }
            if Instant::now() >= srv_deadline {
                panic!(
                    "alice local_server failed to start async: {:?}",
                    alice_app.controller().banner_message
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    // Wait for Owner Alice to finish registration & request the server invite code.
    let alice_ready_deadline = Instant::now() + Duration::from_secs(10);
    let mut requested_invite = false;
    let invite_code = loop {
        render_frames(&mut alice_app, &ctx, 1);
        if let SessionMode::Connected(ref mut sa) = alice_app.controller_mut().session {
            if !requested_invite {
                sa.conn.send(ControlClientFrame::GetInviteCode);
                requested_invite = true;
            }
            if let Some(ref code) = sa.moderation.invite_code {
                break code.clone();
            }
        }
        if Instant::now() >= alice_ready_deadline {
            panic!(
                "alice failed to connect or fetch invite code: {:?}",
                alice_app.controller().banner_message
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };

    bob.server_addr_input = srv_addr;
    bob.begin_connect(
        AuthRequest::Register {
            username: "bob".into(),
            display_name: "Bob Duck".into(),
            password: "bob_safe_123".into(),
            invite_code,
            duck_color: [100, 180, 250],
        },
        None,
    );

    let connect_deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < connect_deadline {
        render_frames(&mut alice_app, &ctx, 1);
        let _ = bob.process_events();
        if let (SessionMode::Connected(sa), SessionMode::Connected(sb)) =
            (&alice_app.controller().session, &bob.session)
            && sa.users.len() >= 2
            && sb.users.len() >= 2
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    assert!(
        matches!(alice_app.controller().session, SessionMode::Connected(_)),
        "Alice failed to connect: {:?}",
        alice_app.controller().banner_message
    );
    assert!(
        matches!(bob.session, SessionMode::Connected(_)),
        "Bob failed to connect: {:?}",
        bob.banner_message
    );

    // Establish E2EE channel epoch & send/edit/react on Markdown messages while rendering GUI frames.
    if let SessionMode::Connected(ref mut sa) = alice_app.controller_mut().session {
        sa.selected_channel = 2;
        ensure_channel_epoch(sa, 2, false);
    }
    let ready_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < ready_deadline {
        render_frames(&mut alice_app, &ctx, 1);
        let _ = bob.process_events();
        if let (SessionMode::Connected(sa), SessionMode::Connected(sb)) =
            (&alice_app.controller().session, &bob.session)
            && sa.e2ee.keyring.active_epoch(2) >= 1
            && sb.e2ee.keyring.active_epoch(2) >= 1
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    if let SessionMode::Connected(ref mut sa) = alice_app.controller_mut().session {
        sa.ui.draft = "**Hello** `rust` @bob@test.com \\*ok\\*\n```rs\nlet n = 5;\n```".into();
        send_active_message(sa);
    }

    let msg_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < msg_deadline {
        render_frames(&mut alice_app, &ctx, 1);
        let _ = bob.process_events();
        if let (SessionMode::Connected(sa), SessionMode::Connected(sb)) =
            (&alice_app.controller().session, &bob.session)
            && sa.messages.get(&2).is_some_and(|v| !v.is_empty())
            && sb.messages.get(&2).is_some_and(|v| !v.is_empty())
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let msg_id = if let SessionMode::Connected(ref mut sa) = alice_app.controller_mut().session {
        let mid = sa
            .messages
            .get(&2)
            .and_then(|v| v.last())
            .map(|m| m.id)
            .expect("Alice sent E2EE message");
        save_edited_message(sa, 2, mid, "Edited **E2EE** message".into());
        for kind in [
            ReactionKind::Quack,
            ReactionKind::Laugh,
            ReactionKind::Sleep,
            ReactionKind::Fire,
        ] {
            sa.conn.send(ControlClientFrame::ToggleReaction {
                channel_id: 2,
                message_id: mid,
                kind,
            });
        }
        sa.conn.send(ControlClientFrame::TogglePinMessage {
            channel_id: 2,
            message_id: mid,
        });
        mid
    } else {
        unreachable!();
    };
    assert!(msg_id > 0);

    // Feed a synthetic decoded image & inspect modals / DM / Safety Number / Voice Stage / Settings.
    let mut dm_peer_id = 0;
    if let SessionMode::Connected(ref sa) = alice_app.controller().session {
        dm_peer_id = sa
            .users
            .iter()
            .find(|u| u.id != sa.me.id)
            .map(|u| u.id)
            .expect("peer bob id");
    }

    if let SessionMode::Connected(ref mut sa) = alice_app.controller_mut().session {
        let fake_hash = [0xABu8; 32];
        let _ = sa
            .bg_tx
            .send_ui(cescord_client_core::core::BgOpResult::ImageDecoded(
                DecodedImageReady {
                    hash: fake_hash,
                    rgba: vec![255u8; 2 * 2 * 4],
                    width: 2,
                    height: 2,
                },
            ));
        sa.ui.show_pinned_popover = true;
        sa.ui.show_quantum_modal = true;
        sa.ui.show_quick_switcher = true;
        sa.ui.show_create_guild = true;
        sa.ui.show_create_channel = true;
        sa.ui.confirm_delete_channel = Some((2, "general-chat".into()));
    }
    render_frames(&mut alice_app, &ctx, 4);

    // Close popups, open DM, and verify DM + Safety Number modal rendering.
    if let SessionMode::Connected(ref mut sa) = alice_app.controller_mut().session {
        sa.ui.show_pinned_popover = false;
        sa.ui.show_quantum_modal = false;
        sa.ui.show_quick_switcher = false;
        sa.ui.show_create_guild = false;
        sa.ui.show_create_channel = false;
        sa.ui.confirm_delete_channel = None;
        sa.self_initiated_dm = Some(dm_peer_id);
        sa.conn.send(ControlClientFrame::OpenDm {
            peer_user_id: dm_peer_id,
        });
    }
    let dm_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dm_deadline {
        render_frames(&mut alice_app, &ctx, 1);
        let _ = bob.process_events();
        if let SessionMode::Connected(ref sa) = alice_app.controller().session
            && sa
                .channels
                .iter()
                .any(|c| c.kind == ChannelKind::DirectMessage)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if let SessionMode::Connected(ref mut sa) = alice_app.controller_mut().session {
        if let Some(dm_ch) = sa
            .channels
            .iter()
            .find(|c| c.kind == ChannelKind::DirectMessage)
        {
            sa.selected_channel = dm_ch.id;
        }
        sa.ui.show_dm_safety_modal = true;
    }
    render_frames(&mut alice_app, &ctx, 3);

    // Exercise Voice Stage UI & `join_voice_channel` / `leave_voice_channel` + Hardware Audio Probe.
    let (_inputs, _outputs) = list_audio_devices();
    if let SessionMode::Connected(ref mut sa) = alice_app.controller_mut().session {
        sa.ui.show_dm_safety_modal = false;
        let voice_ch = sa
            .channels
            .iter()
            .find(|c| c.kind == ChannelKind::Voice)
            .map(|c| c.id)
            .unwrap_or(4);
        join_voice_channel(sa, voice_ch);
        sa.ui.show_voice_stage = true;
    }
    render_frames(&mut alice_app, &ctx, 4);

    if let SessionMode::Connected(ref mut sa) = alice_app.controller_mut().session {
        leave_voice_channel(sa);
        sa.ui.show_voice_stage = false;
        sa.ui.settings_tab = Some(SettingsTab::Account);
    }
    render_frames(&mut alice_app, &ctx, 2);

    if let SessionMode::Connected(ref mut sa) = alice_app.controller_mut().session {
        sa.ui.settings_tab = Some(SettingsTab::VoiceAudio);
        sa.request_audio_devices_refresh();
    }
    let dev_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dev_deadline {
        render_frames(&mut alice_app, &ctx, 1);
        if let SessionMode::Connected(ref sa) = alice_app.controller().session
            && !sa.audio_devices_loading
            && sa.audio_devices_probed
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // Simulate 0-soundcard VM (`inputs = []`, `outputs = []`) and verify UI never loops endlessly.
    if let SessionMode::Connected(ref mut sa) = alice_app.controller_mut().session {
        assert!(!sa.audio_devices_loading);
        assert!(sa.audio_devices_probed);
        let _ = sa
            .bg_tx
            .send_ui(cescord_client_core::core::BgOpResult::AudioDevicesListed {
                inputs: Vec::new(),
                outputs: Vec::new(),
            });
    }
    render_frames(&mut alice_app, &ctx, 4);
    if let SessionMode::Connected(ref mut sa) = alice_app.controller_mut().session {
        assert!(!sa.audio_devices_loading);
        assert!(sa.audio_devices_probed);
        sa.ui.settings_tab = Some(SettingsTab::QuantumSecurity);
    }
    render_frames(&mut alice_app, &ctx, 2);

    bob.logout();
    alice_app.controller_mut().logout();
    render_frames(&mut alice_app, &ctx, 1);
    assert!(
        alice_app.ui_caches_empty(),
        "UiCaches (VRAM textures and Markdown LayoutJobs) must be cleared on logout"
    );

    // Verify 2-step TOFU mismatch confirmation guard renders and stays locked until both checks pass.
    let expected_fp = [0x11u8; 32];
    let received_fp = [0xABu8; 32];
    let mut conflict = cescord_client_core::core::TofuConflict::new(
        "127.0.0.1:4242".into(),
        expected_fp,
        received_fp,
        cescord_client_core::net::AuthRequest::Login {
            username: "alice".into(),
            password: "pw".into(),
        },
    );
    assert!(!conflict.can_trust_new_key());
    conflict.out_of_band_verified = true;
    assert!(!conflict.can_trust_new_key());
    conflict.typed_hex_prefix = "000000".into();
    assert!(!conflict.can_trust_new_key());
    conflict.typed_hex_prefix = "ababab".into();
    assert!(conflict.can_trust_new_key());
    conflict.out_of_band_verified = false;
    conflict.typed_hex_prefix.clear();
    alice_app.controller_mut().tofu_conflict = Some(conflict);
    render_frames(&mut alice_app, &ctx, 2);
    // Verify override remains locked in controller state across renders without user opt-in.
    assert!(
        alice_app
            .controller()
            .tofu_conflict
            .as_ref()
            .is_some_and(|c| !c.can_trust_new_key())
    );
    assert!(
        alice_app
            .controller()
            .tofu_conflict
            .as_ref()
            .is_some_and(|c| !c.focus_cancel_once)
    );
    alice_app.controller_mut().tofu_conflict = None;

    let _ = fs::remove_dir_all(&alice_dir);
    let _ = fs::remove_dir_all(&bob_dir);
}
