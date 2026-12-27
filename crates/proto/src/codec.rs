use crate::control::{ClientHello, ControlClientFrame, ControlServerFrame, ServerHello};
use crate::e2ee::{AuthProof, GroupEpochProposal, PublicIdentityKeys, SignedPrekeyBundle};
use crate::error::ProtoError;
use crate::limits::{
    ATTACHMENT_CHUNK_SIZE, ATTACHMENT_DOWNLOAD_CHUNK_SIZE, ED25519_SIG_LEN, MAX_ADPCM_FRAME_BYTES,
    MAX_ATTACHMENT_BYTES, MAX_AUDIO_SAMPLE_RATE, MAX_AUTH_FRAME_LEN, MAX_BLOBS_PER_MESSAGE,
    MAX_CIPHERTEXT_MSG_LEN, MAX_DISPLAY_NAME_LEN, MAX_EPOCH_BATCH_LEN, MAX_ERROR_MSG_LEN,
    MAX_HISTORY_BATCH_LEN, MAX_INVITE_CODE_LEN, MAX_MEMBERS_PER_EPOCH, MAX_NAME_LEN,
    MAX_PASSWORD_LEN, MAX_PQC_KEY_LEN, MAX_PQC_SIG_LEN, MAX_PREAUTH_FRAME_LEN,
    MAX_RATCHET_STEPS_PER_EPOCH, MAX_REACTIONS_PER_MSG, MAX_REASON_LEN, MAX_SERVER_FRAME_LEN,
    MAX_SNAPSHOT_CHANNELS, MAX_SNAPSHOT_GUILDS, MAX_SNAPSHOT_USERS, MAX_STATUS_LINE_LEN,
    MAX_TOPIC_LEN, MAX_UDP_PACKET_LEN, MAX_USERNAME_LEN, MAX_WRAPPED_KEY_LEN,
    MIN_AUDIO_SAMPLE_RATE,
};
use crate::text::{EncryptedChatMessage, EncryptedChatPayload, MessageBody};
use crate::voice::{UdpVoiceWire, VoicePayloadKind};
use serde::{Serialize, de::DeserializeOwned};

pub fn encode_bounded<T: Serialize>(value: &T, max_len: usize) -> Result<Vec<u8>, ProtoError> {
    let bytes = postcard::to_allocvec(value).map_err(|e| ProtoError::Encode(e.to_string()))?;
    if bytes.len() > max_len {
        return Err(ProtoError::FrameTooLarge {
            len: bytes.len(),
            max: max_len,
        });
    }
    Ok(bytes)
}

pub fn decode_bounded<T: DeserializeOwned>(bytes: &[u8], max_len: usize) -> Result<T, ProtoError> {
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(ProtoError::InvalidFrameSize {
            len: bytes.len(),
            max: max_len,
        });
    }
    let (val, remainder) =
        postcard::take_from_bytes(bytes).map_err(|e| ProtoError::Decode(e.to_string()))?;
    if !remainder.is_empty() {
        return Err(ProtoError::TrailingBytes {
            count: remainder.len(),
        });
    }
    Ok(val)
}

/// Safely reads and validates a 4-byte length-prefixed preauth packet before decoding.
pub fn decode_length_prefixed_preauth<T: DeserializeOwned>(packet: &[u8]) -> Result<T, ProtoError> {
    if packet.len() < 4 {
        return Err(ProtoError::InvalidPreauthHeader(
            "header shorter than 4 bytes",
        ));
    }
    let declared = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]) as usize;
    if declared == 0 || declared > MAX_PREAUTH_FRAME_LEN {
        return Err(ProtoError::InvalidPreauthHeader(
            "preauth frame length exceeds 16 KiB limit",
        ));
    }
    if packet.len() != 4 + declared {
        return Err(ProtoError::InvalidPreauthHeader(
            "preauth payload length does not match header",
        ));
    }
    decode_bounded(&packet[4..], MAX_PREAUTH_FRAME_LEN)
}

pub fn decode_client_hello(bytes: &[u8]) -> Result<ClientHello, ProtoError> {
    let msg: ClientHello = decode_bounded(bytes, MAX_PREAUTH_FRAME_LEN)?;
    if msg.mlkem768_ek.is_empty() || msg.mlkem768_ek.len() > MAX_PQC_KEY_LEN {
        return Err(ProtoError::InvalidCryptoField(
            "mlkem768_ek length out of bounds",
        ));
    }
    Ok(msg)
}

pub fn decode_server_hello(bytes: &[u8]) -> Result<ServerHello, ProtoError> {
    let msg: ServerHello = decode_bounded(bytes, MAX_PREAUTH_FRAME_LEN)?;
    if msg.mlkem768_ct.is_empty()
        || msg.mlkem768_ct.len() > MAX_PQC_KEY_LEN
        || msg.mldsa65_vk.is_empty()
        || msg.mldsa65_vk.len() > MAX_PQC_KEY_LEN
        || msg.ed25519_sig.len() != ED25519_SIG_LEN
        || msg.mldsa65_sig.is_empty()
        || msg.mldsa65_sig.len() > MAX_PQC_SIG_LEN
    {
        return Err(ProtoError::InvalidCryptoField(
            "invalid ServerHello cryptographic field length",
        ));
    }
    Ok(msg)
}

fn validate_public_keys(pk: &PublicIdentityKeys) -> Result<(), ProtoError> {
    if pk.mldsa65_vk.is_empty()
        || pk.mldsa65_vk.len() > MAX_PQC_KEY_LEN
        || pk.mlkem768_ek.is_empty()
        || pk.mlkem768_ek.len() > MAX_PQC_KEY_LEN
    {
        return Err(ProtoError::InvalidCryptoField(
            "invalid user public key length",
        ));
    }
    Ok(())
}

fn validate_signed_prekey(spk: &SignedPrekeyBundle) -> Result<(), ProtoError> {
    if spk.prekey_id == 0
        || spk.created_at_ms == 0
        || spk.mlkem768_ek.is_empty()
        || spk.mlkem768_ek.len() > MAX_PQC_KEY_LEN
        || spk.ed25519_sig.len() != ED25519_SIG_LEN
        || spk.mldsa65_sig.is_empty()
        || spk.mldsa65_sig.len() > MAX_PQC_SIG_LEN
    {
        return Err(ProtoError::InvalidCryptoField(
            "invalid SignedPrekey structure or signature length",
        ));
    }
    Ok(())
}

fn validate_auth_proof(proof: &AuthProof) -> Result<(), ProtoError> {
    if proof.ed25519_sig.len() != ED25519_SIG_LEN
        || proof.mldsa65_sig.is_empty()
        || proof.mldsa65_sig.len() > MAX_PQC_SIG_LEN
    {
        return Err(ProtoError::InvalidCryptoField(
            "invalid AuthProof signature length",
        ));
    }
    Ok(())
}

pub fn validate_epoch_proposal(prop: &GroupEpochProposal) -> Result<(), ProtoError> {
    if prop.envelopes.is_empty() || prop.envelopes.len() > MAX_MEMBERS_PER_EPOCH {
        return Err(ProtoError::InvalidEpochProposal(
            "member envelope count out of bounds",
        ));
    }
    if prop.expected_prev_epoch.checked_add(1) != Some(prop.new_epoch) {
        return Err(ProtoError::InvalidEpochProposal(
            "new_epoch must increment expected_prev_epoch by exactly 1",
        ));
    }
    if prop.ed25519_sig.len() != ED25519_SIG_LEN
        || prop.mldsa65_sig.is_empty()
        || prop.mldsa65_sig.len() > MAX_PQC_SIG_LEN
    {
        return Err(ProtoError::InvalidEpochProposal(
            "invalid proposal signature length",
        ));
    }
    for (i, env) in prop.envelopes.iter().enumerate() {
        if env.mlkem768_ct.is_empty()
            || env.mlkem768_ct.len() > MAX_PQC_KEY_LEN
            || env.wrapped_epoch_secret.is_empty()
            || env.wrapped_epoch_secret.len() > MAX_WRAPPED_KEY_LEN
        {
            return Err(ProtoError::InvalidEpochProposal(
                "invalid member envelope length",
            ));
        }
        if prop.envelopes[..i]
            .iter()
            .any(|prev| prev.recipient_id == env.recipient_id)
        {
            return Err(ProtoError::InvalidEpochProposal(
                "duplicate recipient_id in epoch proposal envelopes",
            ));
        }
    }
    Ok(())
}

/// Strictly validates live epoch proposals: all recipient envelopes must target a signed prekey (`>= 1`).
pub fn validate_v9_epoch_proposal(prop: &GroupEpochProposal) -> Result<(), ProtoError> {
    validate_epoch_proposal(prop)?;
    if prop.envelopes.iter().any(|e| e.recipient_prekey_id == 0) {
        return Err(ProtoError::InvalidEpochProposal(
            "live v9 epoch proposals must target recipient_prekey_id >= 1",
        ));
    }
    Ok(())
}

fn check_char_bound(s: &str, max_chars: usize, field: &'static str) -> Result<(), ProtoError> {
    if s.chars().count() > max_chars {
        return Err(ProtoError::FieldTooLong {
            field,
            max: max_chars,
        });
    }
    Ok(())
}

pub fn validate_chat_payload(env: &EncryptedChatPayload) -> Result<(), ProtoError> {
    if env.sender_seq >= MAX_RATCHET_STEPS_PER_EPOCH
        || env.signed_at_unix_ms == 0
        || env.ciphertext.is_empty()
        || env.ciphertext.len() > MAX_CIPHERTEXT_MSG_LEN
        || env.ed25519_sig.len() != ED25519_SIG_LEN
        || env.mldsa65_sig.is_empty()
        || env.mldsa65_sig.len() > MAX_PQC_SIG_LEN
    {
        return Err(ProtoError::InvalidChatPayload(
            "ciphertext, ratchet counter, timestamp, or sender signature out of bounds",
        ));
    }
    Ok(())
}

fn validate_stored_message_envelope(msg: &EncryptedChatMessage) -> Result<(), ProtoError> {
    check_char_bound(&msg.sender_name, MAX_DISPLAY_NAME_LEN, "sender_name")?;
    if msg.reactions.len() > MAX_REACTIONS_PER_MSG {
        return Err(ProtoError::InvalidControlFrame(
            "message reaction count exceeds limit",
        ));
    }
    for r in &msg.reactions {
        if r.users.len() > MAX_MEMBERS_PER_EPOCH {
            return Err(ProtoError::InvalidControlFrame(
                "reaction user list exceeds member limit",
            ));
        }
    }
    match &msg.payload {
        MessageBody::E2ee(env) => {
            validate_chat_payload(env)?;
            if msg.edited_at_ms.is_some() {
                if env.edit_revision == 0 {
                    return Err(ProtoError::InvalidChatPayload(
                        "edited message must carry edit_revision >= 1",
                    ));
                }
            } else if env.edit_revision != 0 {
                return Err(ProtoError::InvalidChatPayload(
                    "new message must carry edit_revision == 0",
                ));
            }
        }
        MessageBody::SystemNotice(text) => {
            check_char_bound(text, MAX_ERROR_MSG_LEN, "system_notice")?;
        }
    }
    Ok(())
}

pub fn decode_client_frame(bytes: &[u8]) -> Result<ControlClientFrame, ProtoError> {
    let frame: ControlClientFrame = decode_bounded(bytes, MAX_AUTH_FRAME_LEN)?;
    match &frame {
        ControlClientFrame::Register {
            username,
            display_name,
            password,
            invite_code,
            public_keys,
            signed_prekey,
            auth_proof,
            ..
        } => {
            check_char_bound(username, MAX_USERNAME_LEN, "username")?;
            check_char_bound(display_name, MAX_DISPLAY_NAME_LEN, "display_name")?;
            if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
                return Err(ProtoError::InvalidControlFrame(
                    "password length must be 1..=128 bytes",
                ));
            }
            if invite_code.len() > MAX_INVITE_CODE_LEN {
                return Err(ProtoError::InvalidControlFrame(
                    "invite_code exceeds maximum length",
                ));
            }
            validate_public_keys(public_keys)?;
            validate_signed_prekey(signed_prekey)?;
            validate_auth_proof(auth_proof)?;
        }
        ControlClientFrame::Login {
            username,
            password,
            auth_proof,
        } => {
            check_char_bound(username, MAX_USERNAME_LEN, "username")?;
            if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
                return Err(ProtoError::InvalidControlFrame(
                    "password length must be 1..=128 bytes",
                ));
            }
            validate_auth_proof(auth_proof)?;
        }
        ControlClientFrame::LoginWithToken { auth_proof, .. } => {
            validate_auth_proof(auth_proof)?;
        }
        ControlClientFrame::PublishSignedPrekey(spk) => validate_signed_prekey(spk)?,
        ControlClientFrame::SendMessage {
            envelope,
            blob_hashes,
            ..
        } => {
            validate_chat_payload(envelope)?;
            if envelope.edit_revision != 0 {
                return Err(ProtoError::InvalidChatPayload(
                    "SendMessage must carry edit_revision == 0",
                ));
            }
            if blob_hashes.len() > MAX_BLOBS_PER_MESSAGE {
                return Err(ProtoError::InvalidControlFrame(
                    "message blob reference count exceeds limit",
                ));
            }
        }
        ControlClientFrame::EditMessage {
            message_id,
            envelope,
            ..
        } => {
            if *message_id == 0 {
                return Err(ProtoError::InvalidChatPayload(
                    "edit target message_id must be >= 1",
                ));
            }
            validate_chat_payload(envelope)?;
            if envelope.edit_revision == 0 {
                return Err(ProtoError::InvalidChatPayload(
                    "EditMessage must carry edit_revision >= 1",
                ));
            }
        }
        ControlClientFrame::CreateGuild { name, motto } => {
            check_char_bound(name, MAX_NAME_LEN, "guild.name")?;
            check_char_bound(motto, MAX_TOPIC_LEN, "guild.motto")?;
        }
        ControlClientFrame::CreateChannel {
            category,
            name,
            topic,
            ..
        } => {
            check_char_bound(category, MAX_NAME_LEN, "channel.category")?;
            check_char_bound(name, MAX_NAME_LEN, "channel.name")?;
            check_char_bound(topic, MAX_TOPIC_LEN, "channel.topic")?;
        }
        ControlClientFrame::KickUser { reason, .. } => {
            check_char_bound(reason, MAX_REASON_LEN, "kick.reason")?;
        }
        ControlClientFrame::UpdateStatus { status_line } => {
            check_char_bound(status_line, MAX_STATUS_LINE_LEN, "status_line")?;
        }
        ControlClientFrame::ProposeGroupEpoch(prop) => validate_v9_epoch_proposal(prop)?,
        ControlClientFrame::UploadAttachmentStart {
            filename,
            mime,
            total_bytes,
            ..
        } => {
            check_char_bound(filename, 128, "attachment.filename")?;
            check_char_bound(mime, 64, "attachment.mime")?;
            if *total_bytes == 0 || *total_bytes as usize > MAX_ATTACHMENT_BYTES + 64 {
                return Err(ProtoError::InvalidControlFrame(
                    "attachment size out of 1 B..=8 MiB bounds",
                ));
            }
        }
        ControlClientFrame::UploadAttachmentChunk { data, .. }
            if data.is_empty() || data.len() > ATTACHMENT_CHUNK_SIZE + 64 =>
        {
            return Err(ProtoError::InvalidControlFrame(
                "attachment upload chunk size out of bounds",
            ));
        }
        ControlClientFrame::LoadOlderMessages { limit, .. } if *limit == 0 || *limit > 200 => {
            return Err(ProtoError::InvalidControlFrame(
                "LoadOlderMessages limit must be 1..=200",
            ));
        }
        _ => {}
    }
    Ok(frame)
}

pub fn decode_server_frame(bytes: &[u8]) -> Result<ControlServerFrame, ProtoError> {
    let frame: ControlServerFrame = decode_bounded(bytes, MAX_SERVER_FRAME_LEN)?;
    match &frame {
        ControlServerFrame::AuthOk { user, snapshot, .. } => {
            check_char_bound(&user.username, MAX_USERNAME_LEN, "user.username")?;
            check_char_bound(
                &user.display_name,
                MAX_DISPLAY_NAME_LEN,
                "user.display_name",
            )?;
            check_char_bound(&user.status_line, MAX_STATUS_LINE_LEN, "user.status_line")?;
            check_char_bound(&snapshot.server_name, MAX_NAME_LEN, "snapshot.server_name")?;
            if snapshot.guilds.len() > MAX_SNAPSHOT_GUILDS
                || snapshot.channels.len() > MAX_SNAPSHOT_CHANNELS
                || snapshot.users.len() > MAX_SNAPSHOT_USERS
                || snapshot.peer_bundles.len() > MAX_SNAPSHOT_USERS
                || snapshot.banned_users.len() > MAX_SNAPSHOT_USERS
                || snapshot.active_channel_epochs.len() > MAX_SNAPSHOT_CHANNELS
            {
                return Err(ProtoError::InvalidControlFrame(
                    "AuthOk snapshot collection exceeds protocol bounds",
                ));
            }
            for g in &snapshot.guilds {
                check_char_bound(&g.name, MAX_NAME_LEN, "guild.name")?;
                check_char_bound(&g.motto, MAX_TOPIC_LEN, "guild.motto")?;
                check_char_bound(&g.badge_text, 16, "guild.badge_text")?;
            }
            for ch in &snapshot.channels {
                check_char_bound(&ch.category, MAX_NAME_LEN, "channel.category")?;
                check_char_bound(&ch.name, MAX_NAME_LEN, "channel.name")?;
                check_char_bound(&ch.topic, MAX_TOPIC_LEN, "channel.topic")?;
            }
            for u in &snapshot.users {
                check_char_bound(&u.username, MAX_USERNAME_LEN, "user.username")?;
                check_char_bound(&u.display_name, MAX_DISPLAY_NAME_LEN, "user.display_name")?;
                check_char_bound(&u.status_line, MAX_STATUS_LINE_LEN, "user.status_line")?;
            }
            for b in &snapshot.peer_bundles {
                validate_public_keys(&b.keys)?;
                if let Some(ref spk) = b.signed_prekey {
                    validate_signed_prekey(spk)?;
                }
            }
            for bu in &snapshot.banned_users {
                check_char_bound(&bu.username, MAX_USERNAME_LEN, "banned.username")?;
                check_char_bound(
                    &bu.display_name,
                    MAX_DISPLAY_NAME_LEN,
                    "banned.display_name",
                )?;
                check_char_bound(&bu.reason, MAX_REASON_LEN, "banned.reason")?;
                check_char_bound(&bu.banned_by, MAX_DISPLAY_NAME_LEN, "banned.banned_by")?;
            }
        }
        ControlServerFrame::AuthError(msg)
        | ControlServerFrame::ActionError(msg)
        | ControlServerFrame::Kicked(msg) => {
            check_char_bound(msg, MAX_ERROR_MSG_LEN, "server_error.message")?;
        }
        ControlServerFrame::BannedUsersUpdated(list) => {
            if list.len() > MAX_SNAPSHOT_USERS {
                return Err(ProtoError::InvalidControlFrame(
                    "banned_users list exceeds protocol limit",
                ));
            }
            for bu in list {
                check_char_bound(&bu.username, MAX_USERNAME_LEN, "banned.username")?;
                check_char_bound(
                    &bu.display_name,
                    MAX_DISPLAY_NAME_LEN,
                    "banned.display_name",
                )?;
                check_char_bound(&bu.reason, MAX_REASON_LEN, "banned.reason")?;
                check_char_bound(&bu.banned_by, MAX_DISPLAY_NAME_LEN, "banned.banned_by")?;
            }
        }
        ControlServerFrame::PresenceDelta { user } => {
            check_char_bound(&user.username, MAX_USERNAME_LEN, "user.username")?;
            check_char_bound(
                &user.display_name,
                MAX_DISPLAY_NAME_LEN,
                "user.display_name",
            )?;
            check_char_bound(&user.status_line, MAX_STATUS_LINE_LEN, "user.status_line")?;
        }
        ControlServerFrame::PeerBundleUpdated(b) => {
            validate_public_keys(&b.keys)?;
            if let Some(ref spk) = b.signed_prekey {
                validate_signed_prekey(spk)?;
            }
        }
        ControlServerFrame::GroupEpochConfirmed(ep) => validate_v9_epoch_proposal(&ep.proposal)?,
        ControlServerFrame::EpochCollision {
            active_epoch: ep, ..
        } => validate_v9_epoch_proposal(&ep.proposal)?,
        ControlServerFrame::ChannelEpochs { epochs, .. } => {
            if epochs.len() > MAX_EPOCH_BATCH_LEN {
                return Err(ProtoError::InvalidControlFrame(
                    "ChannelEpochs batch exceeds limit",
                ));
            }
            for ep in epochs {
                validate_v9_epoch_proposal(&ep.proposal)?;
            }
        }
        ControlServerFrame::DmOpened {
            channel,
            epochs,
            messages,
        } => {
            check_char_bound(&channel.category, MAX_NAME_LEN, "channel.category")?;
            check_char_bound(&channel.name, MAX_NAME_LEN, "channel.name")?;
            check_char_bound(&channel.topic, MAX_TOPIC_LEN, "channel.topic")?;
            if epochs.len() > MAX_EPOCH_BATCH_LEN || messages.len() > MAX_HISTORY_BATCH_LEN {
                return Err(ProtoError::InvalidControlFrame(
                    "DmOpened epoch or message batch exceeds limit",
                ));
            }
            for ep in epochs {
                validate_v9_epoch_proposal(&ep.proposal)?;
            }
            for m in messages {
                validate_stored_message_envelope(m)?;
            }
        }
        ControlServerFrame::OlderMessages {
            epochs, messages, ..
        } => {
            if epochs.len() > MAX_EPOCH_BATCH_LEN || messages.len() > MAX_HISTORY_BATCH_LEN {
                return Err(ProtoError::InvalidControlFrame(
                    "OlderMessages epoch or message batch exceeds limit",
                ));
            }
            for ep in epochs {
                validate_v9_epoch_proposal(&ep.proposal)?;
            }
            for m in messages {
                validate_stored_message_envelope(m)?;
            }
        }
        ControlServerFrame::MessageAdded(msg) => {
            validate_stored_message_envelope(msg)?;
            if let MessageBody::E2ee(ref env) = msg.payload
                && env.edit_revision != 0
            {
                return Err(ProtoError::InvalidChatPayload(
                    "MessageAdded must carry edit_revision == 0",
                ));
            }
        }
        ControlServerFrame::MessageEdited {
            message_id,
            envelope,
            ..
        } => {
            if *message_id == 0 {
                return Err(ProtoError::InvalidChatPayload(
                    "edit target message_id must be >= 1",
                ));
            }
            validate_chat_payload(envelope)?;
            if envelope.edit_revision == 0 {
                return Err(ProtoError::InvalidChatPayload(
                    "MessageEdited must carry edit_revision >= 1",
                ));
            }
        }
        ControlServerFrame::ReactionUpdated { reactions, .. } => {
            if reactions.len() > MAX_REACTIONS_PER_MSG {
                return Err(ProtoError::InvalidControlFrame(
                    "reaction list exceeds protocol limit",
                ));
            }
            for r in reactions {
                if r.users.len() > MAX_MEMBERS_PER_EPOCH {
                    return Err(ProtoError::InvalidControlFrame(
                        "reaction user list exceeds member limit",
                    ));
                }
            }
        }
        ControlServerFrame::UserTyping { display_name, .. } => {
            check_char_bound(display_name, MAX_DISPLAY_NAME_LEN, "typing.display_name")?;
        }
        ControlServerFrame::GuildCreated(g) => {
            check_char_bound(&g.name, MAX_NAME_LEN, "guild.name")?;
            check_char_bound(&g.motto, MAX_TOPIC_LEN, "guild.motto")?;
            check_char_bound(&g.badge_text, 16, "guild.badge_text")?;
        }
        ControlServerFrame::ChannelCreated(ch) => {
            check_char_bound(&ch.category, MAX_NAME_LEN, "channel.category")?;
            check_char_bound(&ch.name, MAX_NAME_LEN, "channel.name")?;
            check_char_bound(&ch.topic, MAX_TOPIC_LEN, "channel.topic")?;
        }
        ControlServerFrame::ScopedActionError { message, .. } => {
            check_char_bound(message, MAX_REASON_LEN, "scoped_action_error.message")?;
        }
        ControlServerFrame::AttachmentDownloadFailed { reason, .. }
        | ControlServerFrame::AttachmentUploadFailed { reason, .. } => {
            check_char_bound(reason, MAX_REASON_LEN, "attachment.transfer_failed")?;
        }
        ControlServerFrame::AttachmentDownloadStart { total_bytes, .. }
            if *total_bytes == 0 || *total_bytes as usize > MAX_ATTACHMENT_BYTES + 64 =>
        {
            return Err(ProtoError::InvalidControlFrame(
                "server attachment download size exceeds 8 MiB limit",
            ));
        }
        ControlServerFrame::AttachmentDownloadChunk { data, .. }
            if data.is_empty() || data.len() > ATTACHMENT_DOWNLOAD_CHUNK_SIZE =>
        {
            return Err(ProtoError::InvalidControlFrame(
                "attachment download chunk size out of bounds",
            ));
        }
        _ => {}
    }
    Ok(frame)
}

pub fn decode_voice_wire(bytes: &[u8]) -> Result<UdpVoiceWire, ProtoError> {
    let wire: UdpVoiceWire = decode_bounded(bytes, MAX_UDP_PACKET_LEN)?;
    if let UdpVoiceWire::E2eeFrame(ref pkt) = wire
        && (pkt.ciphertext.is_empty()
            || pkt.ciphertext.len() > MAX_UDP_PACKET_LEN
            || pkt.ed25519_sig.len() != ED25519_SIG_LEN)
    {
        return Err(ProtoError::InvalidVoiceFrame(
            "invalid E2EE voice packet size or signature length",
        ));
    }
    Ok(wire)
}

pub fn decode_voice_payload(bytes: &[u8]) -> Result<VoicePayloadKind, ProtoError> {
    let payload: VoicePayloadKind = decode_bounded(bytes, MAX_UDP_PACKET_LEN)?;
    if let VoicePayloadKind::AdpcmFrame {
        sample_rate,
        step_index,
        ref data,
        ..
    } = payload
        && (!(MIN_AUDIO_SAMPLE_RATE..=MAX_AUDIO_SAMPLE_RATE).contains(&sample_rate)
            || step_index > 88
            || data.is_empty()
            || data.len() > MAX_ADPCM_FRAME_BYTES)
    {
        return Err(ProtoError::InvalidVoiceFrame(
            "ADPCM audio header or payload out of safe bounds",
        ));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::PROTOCOL_VERSION;

    #[test]
    fn rejects_oversized_length_prefix_without_panic_or_oom() {
        let mut fake = u32::MAX.to_le_bytes().to_vec();
        fake.extend_from_slice(&[1, 2, 3, 4]);
        assert!(decode_length_prefixed_preauth::<ClientHello>(&fake).is_err());
        assert!(decode_length_prefixed_preauth::<ClientHello>(&[0, 0, 0, 0]).is_err());
        assert!(decode_length_prefixed_preauth::<ClientHello>(&[1, 2]).is_err());
    }

    #[test]
    fn rejects_trailing_garbage_bytes_on_decode() {
        let valid_hello = ClientHello {
            version: PROTOCOL_VERSION,
            client_random: [7u8; 32],
            x25519_pk: [9u8; 32],
            mlkem768_ek: vec![42u8; 1184],
        };
        let mut encoded = encode_bounded(&valid_hello, MAX_PREAUTH_FRAME_LEN).unwrap();
        assert!(decode_client_hello(&encoded).is_ok());
        encoded.push(0xAA);
        assert!(
            matches!(
                decode_client_hello(&encoded),
                Err(ProtoError::TrailingBytes { count: 1 })
            ),
            "trailing garbage bytes must return ProtoError::TrailingBytes"
        );
    }

    #[test]
    fn deterministic_protocol_byte_fuzz_never_panics() {
        let valid_hello = ClientHello {
            version: PROTOCOL_VERSION,
            client_random: [7u8; 32],
            x25519_pk: [9u8; 32],
            mlkem768_ek: vec![42u8; 1184],
        };
        let encoded = encode_bounded(&valid_hello, MAX_PREAUTH_FRAME_LEN).unwrap();
        assert!(decode_client_hello(&encoded).is_ok());

        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            seed.wrapping_mul(0x2545_F491_4F6C_DD1D)
        };

        for iter in 0..10_000usize {
            let mut buf = if iter % 3 == 0 {
                encoded.clone()
            } else {
                let len = (next_u64() as usize) % 512;
                (0..len).map(|_| (next_u64() >> 8) as u8).collect()
            };
            if !buf.is_empty() && iter % 2 == 0 {
                let idx = (next_u64() as usize) % buf.len();
                buf[idx] ^= (1u8).wrapping_shl((next_u64() as u32) % 8);
            }
            let _ = decode_client_hello(&buf);
            let _ = decode_server_hello(&buf);
            let _ = decode_client_frame(&buf);
            let _ = decode_server_frame(&buf);
            let _ = decode_voice_wire(&buf);
            let _ = decode_voice_payload(&buf);
            let _ = decode_length_prefixed_preauth::<ClientHello>(&buf);
        }
    }
}
