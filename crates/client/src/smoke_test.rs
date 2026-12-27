use cescord_client::ui::CesCordApp;
use cescord_client::ui::mascot::build_window_icon;
use cescord_client_core::audio::codec::{AdpcmEncoder, VOICE_FRAME_SAMPLES, VOICE_SAMPLE_RATE};
use cescord_client_core::audio::list_audio_devices;
use cescord_client_core::core::{
    AppController, AuthTab, SessionMode, SettingsTab, join_voice_channel, leave_voice_channel,
};
use cescord_client_core::net::AuthRequest;
use cescord_proto::{ChannelKind, ControlClientFrame, SoundEffect, VoicePayloadKind};
use eframe::glow::HasContext as _;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SmokePhase {
    RegisterAlice,
    WaitConnectAndEpoch,
    OpenVoiceAndSendAudio,
    AwaitPeerAudioAndFrames,
    Done,
}

struct CesCordSmokeApp {
    inner: CesCordApp,
    bob: AppController,
    phase: SmokePhase,
    gl_info: String,
    gl_frames: u32,
    started_at: Instant,
    voice_joined_at: Option<Instant>,
    audio_burst_sent: bool,
    invite_requested: bool,
    bob_id: u64,
    input_devices: usize,
    output_devices: usize,
    result_slot: Arc<Mutex<Option<Result<String, String>>>>,
    alice_dir: PathBuf,
    bob_dir: PathBuf,
}

impl CesCordSmokeApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        rt: Arc<Runtime>,
        alice_dir: PathBuf,
        bob_dir: PathBuf,
        result_slot: Arc<Mutex<Option<Result<String, String>>>>,
    ) -> Self {
        // SAFETY: `gl_context` is active on the creation thread in `eframe` glow startup.
        let gl_info = cc
            .gl
            .as_ref()
            .map(|gl| unsafe {
                format!(
                    "{} | {} | {}",
                    gl.get_parameter_string(eframe::glow::VENDOR),
                    gl.get_parameter_string(eframe::glow::RENDERER),
                    gl.get_parameter_string(eframe::glow::VERSION),
                )
            })
            .unwrap_or_else(|| "NONE".into());

        let (inputs, outputs) = list_audio_devices();
        let mut inner = CesCordApp::new(cc, Arc::clone(&rt), alice_dir.clone());
        {
            let c = inner.controller_mut();
            c.auth_tab = AuthTab::Register;
            c.username_input = "smoke_alice".into();
            c.display_name_input = "Smoke Alice".into();
            c.password_input = "smoke_safe_123".into();
            c.password_confirm_input = "smoke_safe_123".into();
        }
        let bob = AppController::new(rt, bob_dir.clone());
        Self {
            inner,
            bob,
            phase: SmokePhase::RegisterAlice,
            gl_info,
            gl_frames: 0,
            started_at: Instant::now(),
            voice_joined_at: None,
            audio_burst_sent: false,
            invite_requested: false,
            bob_id: 0,
            input_devices: inputs.len(),
            output_devices: outputs.len(),
            result_slot,
            alice_dir,
            bob_dir,
        }
    }

    fn finish(&mut self, ctx: &egui::Context, res: Result<String, String>) {
        if let SessionMode::Connected(ref mut sa) = self.inner.controller_mut().session {
            leave_voice_channel(sa);
        }
        if let SessionMode::Connected(ref mut sb) = self.bob.session {
            leave_voice_channel(sb);
        }
        self.bob.logout();
        self.inner.controller_mut().logout();
        let _ = fs::remove_dir_all(&self.alice_dir);
        let _ = fs::remove_dir_all(&self.bob_dir);
        if let Ok(mut guard) = self.result_slot.lock() {
            *guard = Some(res);
        }
        self.phase = SmokePhase::Done;
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }

    fn send_bob_voice_burst(&mut self) -> Result<(), String> {
        let SessionMode::Connected(ref mut sb) = self.bob.session else {
            return Err("Bob disconnected before sending audio frames.".into());
        };
        let mut enc = AdpcmEncoder::default();
        let mut pcm = [0i16; VOICE_FRAME_SAMPLES];
        for (i, sample) in pcm.iter_mut().enumerate() {
            let t = i as f32 / VOICE_SAMPLE_RATE as f32;
            *sample = ((2.0 * std::f32::consts::PI * 440.0 * t).sin() * 1400.0) as i16;
        }
        for _ in 0..8 {
            let (pred, idx, bytes) = enc.encode_frame(&pcm);
            sb.conn
                .voice_tx
                .try_send(VoicePayloadKind::AdpcmFrame {
                    sample_rate: VOICE_SAMPLE_RATE,
                    pred_sample: pred,
                    step_index: idx,
                    data: bytes,
                })
                .map_err(|e| format!("Failed sending Bob AdpcmFrame: {e}"))?;
        }
        let _ = sb
            .conn
            .voice_tx
            .try_send(VoicePayloadKind::Soundboard(SoundEffect::Quack));
        Ok(())
    }
}

impl eframe::App for CesCordSmokeApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.gl_frames = self.gl_frames.saturating_add(1);
        let _ = self.bob.process_events();

        if self.phase != SmokePhase::Done && self.started_at.elapsed() > Duration::from_secs(18) {
            self.finish(
                &ctx,
                Err(format!(
                    "Smoke test timed out in phase {:?} (gl_frames={}, alice_banner={:?}, bob_banner={:?})",
                    self.phase as u8,
                    self.gl_frames,
                    self.inner.controller().banner_message,
                    self.bob.banner_message
                )),
            );
            return;
        }

        match self.phase {
            SmokePhase::RegisterAlice => {
                if self.gl_info == "NONE" {
                    self.finish(&ctx, Err("OpenGL GPU context (`glow`) is inactive.".into()));
                    return;
                }
                self.inner.controller_mut().start_local_server_and_connect();
                self.phase = SmokePhase::WaitConnectAndEpoch;
            }
            SmokePhase::WaitConnectAndEpoch => {
                if !self.invite_requested
                    && let SessionMode::Connected(ref sa) = self.inner.controller().session
                    && sa.moderation.invite_code.is_none()
                {
                    self.invite_requested = true;
                    sa.conn.send(ControlClientFrame::GetInviteCode);
                }
                let bob_connect_info = if self.bob_id == 0
                    && matches!(self.bob.session, SessionMode::Disconnected)
                    && let SessionMode::Connected(ref sa) = self.inner.controller().session
                    && let Some(ref inv) = sa.moderation.invite_code
                    && let Some(ref srv) = self.inner.controller().local_server
                {
                    Some((srv.tcp_addr.clone(), inv.clone()))
                } else {
                    None
                };
                if let Some((tcp_addr, inv)) = bob_connect_info {
                    self.bob.server_addr_input = tcp_addr;
                    self.bob.begin_connect(
                        AuthRequest::Register {
                            username: "smoke_bob".into(),
                            display_name: "Smoke Bob".into(),
                            password: "smoke_bob_123".into(),
                            invite_code: inv,
                            duck_color: [100, 180, 250],
                        },
                        false,
                    );
                }

                if let (SessionMode::Connected(sa), SessionMode::Connected(sb)) =
                    (&self.inner.controller().session, &self.bob.session)
                    && sa.users.len() >= 2
                    && sb.users.len() >= 2
                {
                    self.bob_id = sb.me.id;
                    self.phase = SmokePhase::OpenVoiceAndSendAudio;
                }
            }
            SmokePhase::OpenVoiceAndSendAudio => {
                let mut err_msg = None;
                let voice_ch = if let SessionMode::Connected(ref mut sa) =
                    self.inner.controller_mut().session
                {
                    let ch = sa
                        .channels
                        .iter()
                        .find(|c| c.kind == ChannelKind::Voice)
                        .map(|c| c.id)
                        .unwrap_or(4);
                    join_voice_channel(sa, ch);
                    sa.ui.settings_tab = None;
                    if let Some(ref v) = sa.voice {
                        if !v.has_input_stream() || !v.has_output_stream() {
                            err_msg = Some(format!(
                                "Failed to open WASAPI mic/speaker stream: {}",
                                v.status_message
                            ));
                        } else if v.has_stream_error() {
                            err_msg = Some(format!(
                                "WASAPI callback error detected: {:?}",
                                v.last_stream_error()
                            ));
                        }
                    } else {
                        err_msg = Some("VoiceEngine failed to start.".into());
                    }
                    ch
                } else {
                    err_msg = Some("Alice lost session before joining voice.".into());
                    4
                };

                if let Some(err) = err_msg {
                    self.finish(&ctx, Err(err));
                    return;
                }

                if let SessionMode::Connected(ref mut sb) = self.bob.session {
                    join_voice_channel(sb, voice_ch);
                }
                self.voice_joined_at = Some(Instant::now());
                self.phase = SmokePhase::AwaitPeerAudioAndFrames;
            }
            SmokePhase::AwaitPeerAudioAndFrames => {
                let joined_for = self
                    .voice_joined_at
                    .map(|t| t.elapsed())
                    .unwrap_or_default();

                // Cycle real OpenGL UI views across Chat, VoiceStage, and Audio Settings.
                if let SessionMode::Connected(ref mut sa) = self.inner.controller_mut().session {
                    match self.gl_frames % 3 {
                        0 => {
                            sa.ui.settings_tab = None;
                            sa.ui.show_voice_stage = true;
                        }
                        1 => {
                            sa.ui.settings_tab = None;
                            sa.ui.show_voice_stage = false;
                        }
                        _ => {
                            sa.ui.settings_tab = Some(SettingsTab::VoiceAudio);
                        }
                    }
                }

                let both_epoch_ready =
                    if let (SessionMode::Connected(sa), SessionMode::Connected(sb)) =
                        (&self.inner.controller().session, &self.bob.session)
                    {
                        let ch = sa.me.voice_channel.unwrap_or(4);
                        sa.e2ee.keyring.active_epoch(ch) >= 1
                            && sb.e2ee.keyring.active_epoch(ch) >= 1
                    } else {
                        false
                    };

                if !self.audio_burst_sent
                    && both_epoch_ready
                    && joined_for >= Duration::from_millis(450)
                {
                    if let Err(e) = self.send_bob_voice_burst() {
                        self.finish(&ctx, Err(e));
                        return;
                    }
                    self.audio_burst_sent = true;
                }

                if let SessionMode::Connected(ref sa) = self.inner.controller().session
                    && let Some(ref v) = sa.voice
                {
                    if v.has_stream_error() {
                        self.finish(
                            &ctx,
                            Err(format!(
                                "WASAPI callback error during active streaming: {:?}",
                                v.last_stream_error()
                            )),
                        );
                        return;
                    }
                    let peer_slots = v.active_peer_slots();
                    if self.gl_frames >= 12
                        && peer_slots.contains(&self.bob_id)
                        && v.has_input_stream()
                        && v.has_output_stream()
                    {
                        let summary = format!(
                            "WINDOWS_SMOKE_OK | gl=[{}] | gl_frames={} | wasapi_devs=({} in/{} out) | status='{}' | udp_e2ee_peer_slots={:?}",
                            self.gl_info,
                            self.gl_frames,
                            self.input_devices,
                            self.output_devices,
                            v.status_message,
                            peer_slots,
                        );
                        self.finish(&ctx, Ok(summary));
                        return;
                    }
                }
            }
            SmokePhase::Done => return,
        }

        self.inner.render_ui(ui);
        if self.phase != SmokePhase::Done {
            ctx.request_repaint();
        }
    }
}

pub fn run_windows_smoke_test(rt: Arc<Runtime>, report_path: Option<PathBuf>) -> ExitCode {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base =
        std::env::temp_dir().join(format!("cescord_win_smoke_{}_{nanos}", std::process::id()));
    let alice_dir = base.join("alice");
    let bob_dir = base.join("bob");
    let _ = fs::create_dir_all(&alice_dir);
    let _ = fs::create_dir_all(&bob_dir);

    let result_slot: Arc<Mutex<Option<Result<String, String>>>> = Arc::new(Mutex::new(None));
    let slot_clone = Arc::clone(&result_slot);
    let alice_clone = alice_dir.clone();
    let bob_clone = bob_dir.clone();

    let viewport = egui::ViewportBuilder::default()
        .with_inner_size([1120.0, 720.0])
        .with_title("CesCord Smoke (OpenGL + WASAPI)")
        .with_decorations(false)
        .with_icon(build_window_icon());
    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    let run_res = eframe::run_native(
        "CesCord",
        native_options,
        Box::new(move |cc| {
            Ok(Box::new(CesCordSmokeApp::new(
                cc,
                Arc::clone(&rt),
                alice_clone,
                bob_clone,
                slot_clone,
            )))
        }),
    );

    let _ = fs::remove_dir_all(&base);
    let outcome = match run_res {
        Err(e) => Err(format!("eframe OpenGL window failed to start: {e}")),
        Ok(()) => result_slot
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .unwrap_or_else(|| Err("Smoke window closed before verification finished.".into())),
    };

    match outcome {
        Ok(msg) => {
            if let Some(p) = report_path {
                let _ = fs::write(p, format!("{msg}\n"));
            }
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            if let Some(p) = report_path {
                let _ = fs::write(p, format!("WINDOWS_SMOKE_FAIL: {err}\n"));
            }
            eprintln!("WINDOWS_SMOKE_FAIL: {err}");
            ExitCode::FAILURE
        }
    }
}
