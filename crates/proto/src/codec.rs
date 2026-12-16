use crate::control::{ClientHello, ControlClientFrame, ControlServerFrame, ServerHello};
use crate::e2ee::{AuthProof, GroupEpochProposal, PublicIdentityKeys};
use crate::limits::{
    ATTACHMENT_CHUNK_SIZE, ATTACHMENT_DOWNLOAD_CHUNK_SIZE, ED25519_SIG_LEN, MAX_ADPCM_FRAME_BYTES,
    MAX_ATTACHMENT_BYTES, MAX_AUDIO_SAMPLE_RATE, MAX_AUTH_FRAME_LEN, MAX_BLOBS_PER_MESSAGE,
    MAX_CIPHERTEXT_MSG_LEN, MAX_DISPLAY_NAME_LEN, MAX_MEMBERS_PER_EPOCH, MAX_NAME_LEN,
    MAX_PASSWORD_LEN, MAX_PQC_KEY_LEN, MAX_PQC_SIG_LEN, MAX_PREAUTH_FRAME_LEN, MAX_REASON_LEN,
    MAX_SERVER_FRAME_LEN, MAX_STATUS_LINE_LEN, MAX_TOPIC_LEN, MAX_UDP_PACKET_LEN, MAX_USERNAME_LEN,
    MAX_WRAPPED_KEY_LEN, MIN_AUDIO_SAMPLE_RATE,
};
use crate::text::{EncryptedChatPayload, MessageBody};
use crate::voice::{UdpVoiceWire, VoicePayloadKind};
use serde::{Serialize, de::DeserializeOwned};

pub fn encode_bounded<T: Serialize>(value: &T, max_len: usize) -> Result<Vec<u8>, String> {
    let bytes = postcard::to_allocvec(value).map_err(|e| format!("Encode gagal: {e}"))?;
    if bytes.len() > max_len {
        return Err(format!(
            "Frame {} byte melebihi batas {max_len} byte.",
            bytes.len()
        ));
    }
    Ok(bytes)
}

pub fn decode_bounded<T: DeserializeOwned>(bytes: &[u8], max_len: usize) -> Result<T, String> {
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(format!(
            "Ukuran frame ditolak ({} byte, maks {max_len}).",
            bytes.len()
        ));
    }
    let (val, remainder) =
        postcard::take_from_bytes(bytes).map_err(|e| format!("Decode gagal: {e}"))?;
    if !remainder.is_empty() {
        return Err(format!(
            "Frame memiliki {} byte sisa yang tidak terpakai.",
            remainder.len()
        ));
    }
    Ok(val)
}

/// Safely reads and validates a 4-byte length-prefixed preauth packet before decoding.
pub fn decode_length_prefixed_preauth<T: DeserializeOwned>(packet: &[u8]) -> Result<T, String> {
    if packet.len() < 4 {
        return Err("Header panjang preauth kurang dari 4 byte.".into());
    }
    let declared = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]) as usize;
    if declared == 0 || declared > MAX_PREAUTH_FRAME_LEN {
        return Err("Panjang frame preauth di luar batas 16 KiB.".into());
    }
    if packet.len() != 4 + declared {
        return Err("Panjang payload preauth tidak cocok dengan header.".into());
    }
    decode_bounded(&packet[4..], MAX_PREAUTH_FRAME_LEN)
}

pub fn decode_client_hello(bytes: &[u8]) -> Result<ClientHello, String> {
    let msg: ClientHello = decode_bounded(bytes, MAX_PREAUTH_FRAME_LEN)?;
    if msg.mlkem768_ek.is_empty() || msg.mlkem768_ek.len() > MAX_PQC_KEY_LEN {
        return Err("Panjang mlkem768_ek di luar batas.".into());
    }
    Ok(msg)
}

pub fn decode_server_hello(bytes: &[u8]) -> Result<ServerHello, String> {
    let msg: ServerHello = decode_bounded(bytes, MAX_PREAUTH_FRAME_LEN)?;
    if msg.mlkem768_ct.is_empty()
        || msg.mlkem768_ct.len() > MAX_PQC_KEY_LEN
        || msg.mldsa65_vk.is_empty()
        || msg.mldsa65_vk.len() > MAX_PQC_KEY_LEN
        || msg.ed25519_sig.len() != ED25519_SIG_LEN
        || msg.mldsa65_sig.is_empty()
        || msg.mldsa65_sig.len() > MAX_PQC_SIG_LEN
    {
        return Err("Panjang field kripto ServerHello tidak valid.".into());
    }
    Ok(msg)
}

fn validate_public_keys(pk: &PublicIdentityKeys) -> Result<(), String> {
    if pk.mldsa65_vk.is_empty()
        || pk.mldsa65_vk.len() > MAX_PQC_KEY_LEN
        || pk.mlkem768_ek.is_empty()
        || pk.mlkem768_ek.len() > MAX_PQC_KEY_LEN
    {
        return Err("Ukuran kunci publik user tidak valid.".into());
    }
    Ok(())
}

fn validate_auth_proof(proof: &AuthProof) -> Result<(), String> {
    if proof.ed25519_sig.len() != ED25519_SIG_LEN
        || proof.mldsa65_sig.is_empty()
        || proof.mldsa65_sig.len() > MAX_PQC_SIG_LEN
    {
        return Err("Ukuran tanda tangan AuthProof tidak valid.".into());
    }
    Ok(())
}

pub fn validate_epoch_proposal(prop: &GroupEpochProposal) -> Result<(), String> {
    if prop.envelopes.is_empty() || prop.envelopes.len() > MAX_MEMBERS_PER_EPOCH {
        return Err("Jumlah amplop kunci anggota di luar batas.".into());
    }
    if prop.expected_prev_epoch.checked_add(1) != Some(prop.new_epoch) {
        return Err("Nomor epoch harus meningkat tepat +1 tanpa overflow.".into());
    }
    if prop.ed25519_sig.len() != ED25519_SIG_LEN
        || prop.mldsa65_sig.is_empty()
        || prop.mldsa65_sig.len() > MAX_PQC_SIG_LEN
    {
        return Err("Ukuran tanda tangan proposal epoch tidak valid.".into());
    }
    for (i, env) in prop.envelopes.iter().enumerate() {
        if env.mlkem768_ct.is_empty()
            || env.mlkem768_ct.len() > MAX_PQC_KEY_LEN
            || env.wrapped_epoch_secret.is_empty()
            || env.wrapped_epoch_secret.len() > MAX_WRAPPED_KEY_LEN
        {
            return Err("Ukuran amplop anggota tidak valid.".into());
        }
        if prop.envelopes[..i]
            .iter()
            .any(|prev| prev.recipient_id == env.recipient_id)
        {
            return Err("Duplikat recipient_id pada amplop proposal epoch.".into());
        }
    }
    Ok(())
}

fn check_char_bound(s: &str, max_chars: usize, field: &str) -> Result<(), String> {
    if s.chars().count() > max_chars {
        return Err(format!(
            "Field '{field}' melebihi batas {max_chars} karakter."
        ));
    }
    Ok(())
}

pub fn validate_chat_payload(env: &EncryptedChatPayload) -> Result<(), String> {
    if env.ciphertext.is_empty()
        || env.ciphertext.len() > MAX_CIPHERTEXT_MSG_LEN
        || env.ed25519_sig.len() != ED25519_SIG_LEN
        || env.mldsa65_sig.is_empty()
        || env.mldsa65_sig.len() > MAX_PQC_SIG_LEN
    {
        return Err("Ciphertext atau tanda tangan pengirim pesan tidak valid.".into());
    }
    Ok(())
}

pub fn decode_client_frame(bytes: &[u8]) -> Result<ControlClientFrame, String> {
    let frame: ControlClientFrame = decode_bounded(bytes, MAX_AUTH_FRAME_LEN)?;
    match &frame {
        ControlClientFrame::Register {
            username,
            display_name,
            password,
            public_keys,
            auth_proof,
            ..
        } => {
            check_char_bound(username, MAX_USERNAME_LEN, "username")?;
            check_char_bound(display_name, MAX_DISPLAY_NAME_LEN, "display_name")?;
            if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
                return Err("Panjang password tidak valid (1..=128 byte).".into());
            }
            validate_public_keys(public_keys)?;
            validate_auth_proof(auth_proof)?;
        }
        ControlClientFrame::Login {
            username,
            password,
            auth_proof,
        } => {
            check_char_bound(username, MAX_USERNAME_LEN, "username")?;
            if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
                return Err("Panjang password tidak valid (1..=128 byte).".into());
            }
            validate_auth_proof(auth_proof)?;
        }
        ControlClientFrame::LoginWithToken { auth_proof, .. } => {
            validate_auth_proof(auth_proof)?;
        }
        ControlClientFrame::SendMessage {
            envelope,
            blob_hashes,
            ..
        } => {
            validate_chat_payload(envelope)?;
            if blob_hashes.len() > MAX_BLOBS_PER_MESSAGE {
                return Err("Daftar blob pesan melebihi batas.".into());
            }
        }
        ControlClientFrame::EditMessage {
            message_id,
            envelope,
            ..
        } => {
            if *message_id == 0 {
                return Err("Target message_id edit tidak valid.".into());
            }
            validate_chat_payload(envelope)?;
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
        ControlClientFrame::ProposeGroupEpoch(prop) => validate_epoch_proposal(prop)?,
        ControlClientFrame::UploadAttachmentStart {
            filename,
            mime,
            total_bytes,
            ..
        } => {
            check_char_bound(filename, 128, "attachment.filename")?;
            check_char_bound(mime, 64, "attachment.mime")?;
            if *total_bytes == 0 || *total_bytes as usize > MAX_ATTACHMENT_BYTES + 64 {
                return Err("Ukuran lampiran di luar batas 1B..=8MiB.".into());
            }
        }
        ControlClientFrame::UploadAttachmentChunk { data, .. }
            if data.is_empty() || data.len() > ATTACHMENT_CHUNK_SIZE + 64 =>
        {
            return Err("Ukuran chunk lampiran tidak valid.".into());
        }
        ControlClientFrame::LoadOlderMessages { limit, .. } if *limit == 0 || *limit > 200 => {
            return Err("Batas LoadOlderMessages harus 1..=200.".into());
        }
        _ => {}
    }
    Ok(frame)
}

pub fn decode_server_frame(bytes: &[u8]) -> Result<ControlServerFrame, String> {
    let frame: ControlServerFrame = decode_bounded(bytes, MAX_SERVER_FRAME_LEN)?;
    match &frame {
        ControlServerFrame::AuthOk { snapshot, .. } => {
            for b in &snapshot.peer_bundles {
                validate_public_keys(&b.keys)?;
            }
        }
        ControlServerFrame::PeerBundleUpdated(b) => validate_public_keys(&b.keys)?,
        ControlServerFrame::GroupEpochConfirmed(ep)
        | ControlServerFrame::EpochCollision {
            active_epoch: ep, ..
        } => validate_epoch_proposal(&ep.proposal)?,
        ControlServerFrame::ChannelEpochs { epochs, .. } => {
            for ep in epochs {
                validate_epoch_proposal(&ep.proposal)?;
            }
        }
        ControlServerFrame::DmOpened {
            epochs, messages, ..
        }
        | ControlServerFrame::OlderMessages {
            epochs, messages, ..
        } => {
            for ep in epochs {
                validate_epoch_proposal(&ep.proposal)?;
            }
            for m in messages {
                if let MessageBody::E2ee(ref env) = m.payload {
                    validate_chat_payload(env)?;
                }
            }
        }
        ControlServerFrame::MessageAdded(msg) => {
            if let MessageBody::E2ee(ref env) = msg.payload {
                validate_chat_payload(env)?;
            }
        }
        ControlServerFrame::MessageEdited {
            message_id,
            envelope,
            ..
        } => {
            if *message_id == 0 {
                return Err("Target message_id edit tidak valid.".into());
            }
            validate_chat_payload(envelope)?;
        }
        ControlServerFrame::AttachmentDownloadFailed { reason, .. }
        | ControlServerFrame::AttachmentUploadFailed { reason, .. } => {
            check_char_bound(reason, MAX_REASON_LEN, "attachment.transfer_failed")?;
        }
        ControlServerFrame::AttachmentDownloadStart { total_bytes, .. }
            if *total_bytes == 0 || *total_bytes as usize > MAX_ATTACHMENT_BYTES + 64 =>
        {
            return Err("Ukuran unduhan lampiran server melebihi batas 8 MiB.".into());
        }
        ControlServerFrame::AttachmentDownloadChunk { data, .. }
            if data.is_empty() || data.len() > ATTACHMENT_DOWNLOAD_CHUNK_SIZE =>
        {
            return Err("Ukuran chunk unduhan lampiran tidak valid.".into());
        }
        _ => {}
    }
    Ok(frame)
}

pub fn decode_voice_wire(bytes: &[u8]) -> Result<UdpVoiceWire, String> {
    let wire: UdpVoiceWire = decode_bounded(bytes, MAX_UDP_PACKET_LEN)?;
    if let UdpVoiceWire::E2eeFrame(ref pkt) = wire
        && (pkt.ciphertext.is_empty()
            || pkt.ciphertext.len() > MAX_UDP_PACKET_LEN
            || pkt.ed25519_sig.len() != ED25519_SIG_LEN)
    {
        return Err("Ukuran atau tanda tangan paket suara E2EE tidak valid.".into());
    }
    Ok(wire)
}

pub fn decode_voice_payload(bytes: &[u8]) -> Result<VoicePayloadKind, String> {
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
        return Err("Header/ukuran frame audio ADPCM di luar batas aman.".into());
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
            decode_client_hello(&encoded).is_err(),
            "trailing garbage bytes MUST be rejected"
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
