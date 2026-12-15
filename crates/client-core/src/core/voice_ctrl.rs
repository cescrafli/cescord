use crate::core::e2ee_ctrl::ensure_channel_epoch;
use crate::core::state::ActiveSession;
use cescord_proto::ChannelId;

pub fn join_voice_channel(sess: &mut ActiveSession, ch_id: ChannelId) {
    ensure_channel_epoch(sess, ch_id, false);
    let ep = sess.keyring.active_epoch(ch_id);
    if let Some(key) = sess.keyring.get_key(ch_id, ep).cloned() {
        sess.conn.voice_crypto.install_epoch_key(key);
    }
    sess.conn.join_voice(ch_id, ep);
    sess.show_voice_stage = true;
}
