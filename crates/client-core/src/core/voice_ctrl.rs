use crate::audio::VoiceEngine;
use crate::core::e2ee_ctrl::ensure_channel_epoch_for_voice;
use crate::core::state::ActiveSession;
use cescord_proto::{ChannelId, ControlClientFrame};

/// Lazily initializes `VoiceEngine` only while inside a voice channel or testing the mic,
/// avoiding constant background microphone capture when idle.
fn ensure_voice_engine_running(sess: &mut ActiveSession) {
    if sess.voice.is_none() {
        let engine = VoiceEngine::start_with_devices(
            sess.conn.voice_tx.clone(),
            sess.selected_input_device.as_deref(),
            sess.selected_output_device.as_deref(),
        );
        sync_audio_params(sess, &engine);
        if !engine.has_input_stream() || !engine.has_output_stream() {
            let _ = sess.bg_tx.send_ui(crate::core::state::BgOpResult::Error(
                engine.status_message.clone(),
            ));
            sess.notify_wakeup();
        }
        sess.conn
            .voice_crypto
            .set_audio_sink(Some(engine.audio_sink()));
        sess.voice = Some(engine);
    }
}

fn sync_audio_params(sess: &ActiveSession, engine: &VoiceEngine) {
    engine.set_muted(sess.me.muted);
    engine.set_deafened(sess.me.deafened);
    engine.set_push_to_talk(sess.push_to_talk);
    engine.set_mic_gain(sess.mic_gain);
    engine.set_vad_threshold(sess.vad_threshold);
    engine.set_mic_test(sess.mic_test_active);
}

fn maybe_stop_voice_engine(sess: &mut ActiveSession) {
    if sess.me.voice_channel.is_none() && !sess.mic_test_active {
        sess.conn.voice_crypto.set_audio_sink(None);
        sess.voice = None;
    }
}

pub fn join_voice_channel(sess: &mut ActiveSession, ch_id: ChannelId) {
    ensure_channel_epoch_for_voice(sess, ch_id);
    ensure_voice_engine_running(sess);
    let ep = sess.e2ee.keyring.active_epoch(ch_id);
    if let Some(voice_key) = sess.e2ee.keyring.get_voice_key(ch_id, ep).cloned() {
        sess.conn.voice_crypto.install_voice_key(voice_key);
    }
    sess.me.voice_channel = Some(ch_id);
    sess.conn.join_voice(ch_id, ep);
    sess.ui.show_voice_stage = true;
}

pub fn leave_voice_channel(sess: &mut ActiveSession) {
    sess.me.voice_channel = None;
    sess.ui.show_voice_stage = false;
    sess.conn.send(ControlClientFrame::LeaveVoice);
    maybe_stop_voice_engine(sess);
}

pub fn set_mic_test_enabled(sess: &mut ActiveSession, enabled: bool) {
    sess.mic_test_active = enabled;
    if enabled {
        ensure_voice_engine_running(sess);
        if let Some(ref v) = sess.voice {
            v.set_mic_test(true);
        }
    } else {
        if let Some(ref v) = sess.voice {
            v.set_mic_test(false);
        }
        maybe_stop_voice_engine(sess);
    }
}

/// Drops the old `VoiceEngine` stream BEFORE opening the newly selected input/output hardware
/// so exclusive backends (WASAPI/ALSA) never collide with the previous stream.
pub fn apply_voice_devices(
    sess: &mut ActiveSession,
    input: Option<String>,
    output: Option<String>,
) {
    sess.selected_input_device = input;
    sess.selected_output_device = output;
    if sess.voice.is_some() {
        sess.conn.voice_crypto.set_audio_sink(None);
        sess.voice = None;
        ensure_voice_engine_running(sess);
    }
}
