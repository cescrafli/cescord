//! Explicit protocol sizing and rate/capacity bounds to defeat memory-exhaustion inputs.

pub const PROTOCOL_VERSION: u16 = 9;

/// Hard cap on per-sender symmetric ratchet steps within a single epoch (prevents O(u64::MAX) DoS).
pub const MAX_RATCHET_STEPS_PER_EPOCH: u64 = 4096;
/// Trigger background epoch rotation before hitting the hard per-epoch ratchet limit.
pub const SOFT_ROTATE_RATCHET_THRESHOLD: u64 = 3840;
pub const MAX_INVITE_CODE_LEN: usize = 64;

/// Hard cap before handshake authentication so unauthenticated LAN peers cannot exhaust memory.
pub const MAX_PREAUTH_FRAME_LEN: usize = 16 * 1024;
/// Hard cap after authentication for client requests (covers 128-member epochs + 32 KiB upload chunks).
pub const MAX_AUTH_FRAME_LEN: usize = 256 * 1024;
/// Hard cap for server-to-client responses (covers chunked 64 KiB downloads and byte-bounded epoch/history batches).
pub const MAX_SERVER_FRAME_LEN: usize = 4 * 1024 * 1024;

pub const MAX_SNAPSHOT_USERS: usize = 256;
pub const MAX_SNAPSHOT_CHANNELS: usize = 512;
pub const MAX_SNAPSHOT_GUILDS: usize = 64;
pub const MAX_EPOCH_BATCH_LEN: usize = 64;
pub const MAX_HISTORY_BATCH_LEN: usize = 200;
pub const MAX_REACTIONS_PER_MSG: usize = 16;
pub const MAX_ERROR_MSG_LEN: usize = 512;

pub const MAX_ATTACHMENT_BYTES: usize = 8 * 1024 * 1024;
pub const ATTACHMENT_CHUNK_SIZE: usize = 32 * 1024;
pub const ATTACHMENT_DOWNLOAD_CHUNK_SIZE: usize = 64 * 1024;
pub const CHAT_PADDING_BLOCK_BYTES: usize = 128;

/// Keep UDP datagrams below standard 1500-byte Ethernet MTU.
pub const MAX_UDP_PACKET_LEN: usize = 1200;

pub const MAX_USERNAME_LEN: usize = 24;
pub const MAX_DISPLAY_NAME_LEN: usize = 32;
pub const MAX_PASSWORD_LEN: usize = 128;
pub const MAX_REASON_LEN: usize = 256;
pub const MAX_STATUS_LINE_LEN: usize = 128;
pub const MAX_NAME_LEN: usize = 48;
pub const MAX_TOPIC_LEN: usize = 256;
pub const MAX_PLAINTEXT_BODY_LEN: usize = 2000;
pub const MAX_REPLY_PREVIEW_LEN: usize = 120;
pub const MAX_CIPHERTEXT_MSG_LEN: usize = 9 * 1024;
pub const MAX_MEMBERS_PER_EPOCH: usize = 128;
pub const MAX_BLOBS_PER_MESSAGE: usize = 4;

pub const ED25519_SIG_LEN: usize = 64;
pub const MAX_PQC_KEY_LEN: usize = 4096;
pub const MAX_PQC_SIG_LEN: usize = 4096;
pub const MAX_WRAPPED_KEY_LEN: usize = 256;

pub const MIN_AUDIO_SAMPLE_RATE: u32 = 8_000;
pub const MAX_AUDIO_SAMPLE_RATE: u32 = 96_000;
pub const MAX_ADPCM_FRAME_BYTES: usize = 512;
