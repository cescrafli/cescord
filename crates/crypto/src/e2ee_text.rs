use crate::auth::random_bytes;
use crate::group_keys::{ChannelEpochKey, ReplayWindow};
use crate::identity::{HybridUserIdentity, verify_user_hybrid_signature};
use blake3::Hasher;
use cescord_proto::codec::{decode_bounded, encode_bounded};
use cescord_proto::{
    CHAT_PADDING_BLOCK_BYTES, ChannelId, EncryptedChatPayload, EpochId, MAX_CIPHERTEXT_MSG_LEN,
    MAX_PLAINTEXT_BODY_LEN, PlainChatContent, PublicIdentityKeys, UserId,
};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;

const DOMAIN_GROUP_TEXT_KEY: &str = "CesCord-v6-GroupTextSenderKey";
const DOMAIN_CHAT_SENDER_SIG: &str = "CesCord-v6-ChatSenderSig";

fn text_nonce(epoch: EpochId, seq: u64) -> Nonce {
    let mut b = [0u8; 12];
    b[..4].copy_from_slice(&(epoch as u32).to_le_bytes());
    b[4..12].copy_from_slice(&seq.to_le_bytes());
    Nonce::from(b)
}

fn text_aad(
    channel_id: ChannelId,
    epoch: EpochId,
    sender_id: UserId,
    sender_instance_id: u64,
    seq: u64,
) -> [u8; 48] {
    let mut aad = [0u8; 48];
    aad[..8].copy_from_slice(b"CCORDT6!");
    aad[8..16].copy_from_slice(&channel_id.to_le_bytes());
    aad[16..24].copy_from_slice(&epoch.to_le_bytes());
    aad[24..32].copy_from_slice(&sender_id.to_le_bytes());
    aad[32..40].copy_from_slice(&sender_instance_id.to_le_bytes());
    aad[40..48].copy_from_slice(&seq.to_le_bytes());
    aad
}

fn chat_sig_digest(
    channel_id: ChannelId,
    epoch: EpochId,
    sender_id: UserId,
    sender_instance_id: u64,
    seq: u64,
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(DOMAIN_CHAT_SENDER_SIG);
    h.update(&channel_id.to_le_bytes());
    h.update(&epoch.to_le_bytes());
    h.update(&sender_id.to_le_bytes());
    h.update(&sender_instance_id.to_le_bytes());
    h.update(&seq.to_le_bytes());
    h.update(&(ciphertext.len() as u32).to_le_bytes());
    h.update(ciphertext);
    *h.finalize().as_bytes()
}

fn pad_to_bucket(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let min_len = raw
        .len()
        .checked_add(4)
        .ok_or_else(|| "Panjang pesan melebihi batas.".to_string())?;
    let padded_len = min_len.next_multiple_of(CHAT_PADDING_BLOCK_BYTES);
    if padded_len + 16 > MAX_CIPHERTEXT_MSG_LEN {
        return Err("Panjang pesan ter-pad melebihi batas ciphertext.".into());
    }
    let mut buf = Zeroizing::new(vec![0u8; padded_len]);
    buf[..4].copy_from_slice(&(raw.len() as u32).to_le_bytes());
    buf[4..4 + raw.len()].copy_from_slice(raw);
    Ok(buf)
}

fn unpad_bucket(padded: &[u8]) -> Result<&[u8], String> {
    if padded.len() < 4 || !padded.len().is_multiple_of(CHAT_PADDING_BLOCK_BYTES) {
        return Err("Format padding pesan E2EE tidak valid.".into());
    }
    let raw_len = u32::from_le_bytes(padded[..4].try_into().unwrap()) as usize;
    if raw_len == 0 || 4 + raw_len > padded.len() {
        return Err("Panjang payload di dalam padding E2EE korup.".into());
    }
    Ok(&padded[4..4 + raw_len])
}

/// End-to-End encrypts plaintext chat content with 128-byte bucket padding,
/// AEAD (`CCORDT6!`), and hybrid sender signature (`Ed25519 + ML-DSA-65`).
pub fn seal_chat_payload(
    epoch_key: &ChannelEpochKey,
    sender_identity: &HybridUserIdentity,
    sender_id: UserId,
    sender_instance_id: u64,
    sender_seq: u64,
    content: &PlainChatContent,
) -> Result<EncryptedChatPayload, String> {
    if content.body.chars().count() > MAX_PLAINTEXT_BODY_LEN {
        return Err(format!(
            "Panjang pesan teks melebihi batas {MAX_PLAINTEXT_BODY_LEN} karakter."
        ));
    }
    let sender_key =
        epoch_key.derive_sender_key(DOMAIN_GROUP_TEXT_KEY, sender_id, sender_instance_id);
    let cipher = ChaCha20Poly1305::new((&*sender_key).into());
    let raw = Zeroizing::new(encode_bounded(content, MAX_CIPHERTEXT_MSG_LEN - 144)?);
    let padded = pad_to_bucket(&raw)?;
    let nonce = text_nonce(epoch_key.epoch, sender_seq);
    let aad = text_aad(
        epoch_key.channel_id,
        epoch_key.epoch,
        sender_id,
        sender_instance_id,
        sender_seq,
    );
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &padded,
                aad: &aad,
            },
        )
        .map_err(|_| "Enkripsi pesan E2EE ChaCha20-Poly1305 gagal.".to_string())?;
    let sig_digest = chat_sig_digest(
        epoch_key.channel_id,
        epoch_key.epoch,
        sender_id,
        sender_instance_id,
        sender_seq,
        &ciphertext,
    );
    let (ed25519_sig, mldsa65_sig) = sender_identity.sign_hybrid(&sig_digest);
    Ok(EncryptedChatPayload {
        epoch: epoch_key.epoch,
        sender_instance_id,
        sender_seq,
        ciphertext,
        ed25519_sig,
        mldsa65_sig,
    })
}

/// Verifies the sender's hybrid signature, decrypts AEAD (`CCORDT6!`), and unpads stored/historical messages.
pub fn open_chat_payload_stateless(
    epoch_key: &ChannelEpochKey,
    sender_keys: &PublicIdentityKeys,
    sender_id: UserId,
    payload: &EncryptedChatPayload,
) -> Result<PlainChatContent, String> {
    if payload.epoch != epoch_key.epoch {
        return Err("Epoch pesan tidak cocok dengan kunci.".into());
    }
    let sig_digest = chat_sig_digest(
        epoch_key.channel_id,
        payload.epoch,
        sender_id,
        payload.sender_instance_id,
        payload.sender_seq,
        &payload.ciphertext,
    );
    verify_user_hybrid_signature(
        sender_keys,
        &sig_digest,
        &payload.ed25519_sig,
        &payload.mldsa65_sig,
    )?;

    let sender_key =
        epoch_key.derive_sender_key(DOMAIN_GROUP_TEXT_KEY, sender_id, payload.sender_instance_id);
    let cipher = ChaCha20Poly1305::new((&*sender_key).into());
    let nonce = text_nonce(payload.epoch, payload.sender_seq);
    let aad = text_aad(
        epoch_key.channel_id,
        payload.epoch,
        sender_id,
        payload.sender_instance_id,
        payload.sender_seq,
    );
    let padded = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &payload.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                "Autentikasi/dekripsi pesan E2EE gagal (tampering/kunci salah).".to_string()
            })?,
    );
    let raw = unpad_bucket(&padded)?;
    let content: PlainChatContent = decode_bounded(raw, MAX_CIPHERTEXT_MSG_LEN)?;
    if content.body.chars().count() > MAX_PLAINTEXT_BODY_LEN {
        return Err("Isi pesan E2EE melebihi batas karakter yang diizinkan.".into());
    }
    Ok(content)
}

/// Decrypts a live incoming E2EE message while strictly rejecting duplicates/replays.
pub fn open_chat_payload_live(
    epoch_key: &ChannelEpochKey,
    sender_keys: &PublicIdentityKeys,
    sender_id: UserId,
    payload: &EncryptedChatPayload,
    replay_guard: &mut ReplayWindow,
) -> Result<PlainChatContent, String> {
    if !replay_guard.check_candidate(payload.sender_seq) {
        return Err("Replay pesan teks E2EE ditolak (seq duplikat/kedaluwarsa).".into());
    }
    let plain = open_chat_payload_stateless(epoch_key, sender_keys, sender_id, payload)?;
    replay_guard.commit(payload.sender_seq);
    Ok(plain)
}

fn attachment_aad(channel_id: ChannelId, sender_id: UserId) -> [u8; 25] {
    let mut aad = [0u8; 25];
    aad[..9].copy_from_slice(b"CCORDATT4");
    aad[9..17].copy_from_slice(&channel_id.to_le_bytes());
    aad[17..25].copy_from_slice(&sender_id.to_le_bytes());
    aad
}

pub type SealedAttachment = (Vec<u8>, [u8; 32], [u8; 12]);

/// Client-side per-file E2EE encryption bound strictly to `(channel_id, sender_id)`.
pub fn encrypt_attachment_bytes(
    plaintext: &[u8],
    channel_id: ChannelId,
    sender_id: UserId,
) -> Result<SealedAttachment, String> {
    let key = Zeroizing::new(random_bytes::<32>()?);
    let nonce = Zeroizing::new(random_bytes::<12>()?);
    let aad = attachment_aad(channel_id, sender_id);
    let ct = ChaCha20Poly1305::new((&*key).into())
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "Enkripsi lampiran E2EE gagal.".to_string())?;
    Ok((ct, *key, *nonce))
}

/// Client-side attachment decryption verifying `(channel_id, sender_id)` binding in AEAD AAD.
pub fn decrypt_attachment_bytes(
    ciphertext: &[u8],
    file_key: &[u8; 32],
    file_nonce: &[u8; 12],
    channel_id: ChannelId,
    sender_id: UserId,
) -> Result<Vec<u8>, String> {
    let aad = attachment_aad(channel_id, sender_id);
    ChaCha20Poly1305::new(file_key.into())
        .decrypt(
            &Nonce::from(*file_nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| "Dekripsi lampiran E2EE gagal (tampering/cross-channel swap).".to_string())
}
