//! Explicit protocol sizing and rate/capacity bounds to defeat memory-exhaustion inputs.

pub const PROTOCOL_VERSION: u16 = 4;

/// Hard cap before handshake authentication so unauthenticated LAN peers cannot exhaust memory.
pub const MAX_PREAUTH_FRAME_LEN: usize = 16 * 1024;
/// Hard cap after authentication for client requests (covers 128-member epochs + 32 KiB upload chunks).
pub const MAX_AUTH_FRAME_LEN: usize = 256 * 1024;
/// Hard cap for server-to-client responses (covers initial snapshot + 8 MiB attachment downloads).
pub const MAX_SERVER_FRAME_LEN: usize = 9 * 1024 * 1024;

pub const MAX_ATTACHMENT_BYTES: usize = 8 * 1024 * 1024;
pub const ATTACHMENT_CHUNK_SIZE: usize = 32 * 1024;

/// Keep UDP datagrams below standard 1500-byte Ethernet MTU.
pub const MAX_UDP_PACKET_LEN: usize = 1200;

pub const MAX_USERNAME_LEN: usize = 24;
pub const MAX_DISPLAY_NAME_LEN: usize = 32;
pub const MAX_PLAINTEXT_BODY_LEN: usize = 2000;
pub const MAX_CIPHERTEXT_MSG_LEN: usize = 8 * 1024;
pub const MAX_MEMBERS_PER_EPOCH: usize = 128;
pub const MAX_BLOBS_PER_MESSAGE: usize = 4;

pub const MAX_PQC_KEY_LEN: usize = 4096;
pub const MAX_PQC_SIG_LEN: usize = 4096;
pub const MAX_WRAPPED_KEY_LEN: usize = 256;
