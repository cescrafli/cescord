# CesCord Protocol and Crypto Specification (`PROTOCOL_VERSION = 5`)

## Framing and wire limits

Structured TCP control and payload frames encode with `postcard` inside 4 byte little endian length prefixes validated in `crates/proto/src/limits.rs` and `crates/proto/src/codec.rs`:

```text
PROTOCOL_VERSION       = 5
MAX_PREAUTH_FRAME_LEN  = 16 KiB       (ClientHello / ServerHello)
MAX_AUTH_FRAME_LEN     = 256 KiB      (Client requests & upload chunks)
MAX_SERVER_FRAME_LEN   = 9 MiB        (Paginated snapshot & attachment downloads)
MAX_ATTACHMENT_BYTES   = 8 MiB        (Attachment size ceiling)
ATTACHMENT_CHUNK_SIZE  = 32 KiB       (Streaming upload chunk size)
MAX_UDP_PACKET_LEN     = 1200 B       (Encrypted UDP datagram ceiling)
MAX_CIPHERTEXT_MSG_LEN = 8 KiB        (Encrypted chat message ceiling)
MAX_PLAINTEXT_BODY_LEN = 2000 chars   (UTF-8 character cap per message)
MAX_USERNAME_LEN       = 24 B
MAX_DISPLAY_NAME_LEN   = 32 B
MAX_PASSWORD_LEN       = 128 B
MAX_MEMBERS_PER_EPOCH  = 128          (Max recipients per GroupEpochProposal)
MAX_BLOBS_PER_MESSAGE  = 4            (Max attachment links per message)
MIN_AUDIO_SAMPLE_RATE  = 8000 Hz
MAX_AUDIO_SAMPLE_RATE  = 96000 Hz
MAX_ADPCM_FRAME_BYTES  = 512 B
```

`decode_bounded` verifies that incoming payloads are populated and within `max_len` before calling `postcard::take_from_bytes`, rejecting any leftover trailing bytes. Frame specific decoders (`decode_client_hello`, `decode_server_hello`, `decode_client_frame`, `decode_server_frame`, `decode_voice_payload`) then enforce field bounds, signature lengths, and audio rate limits. Fixed byte vector compatibility is tested in `crates/proto/tests/golden_wire.rs`.

## Transport handshake and session keys

The TCP handshake in `crates/crypto/src/transport.rs` completes before credentials move across the socket:

1. Client sends `ClientHello { version: 5, client_random[32], x25519_pk[32], mlkem768_ek }`.
2. Server validates the `ML-KEM-768` encapsulation key per FIPS 203, computes `ss_classic = X25519(sk_s, pk_c)` with `.was_contributory()`, and runs `(mlkem_ct, ss_pqc) = ML-KEM-768::Encapsulate(mlkem768_ek)`.
3. Both sides hash the transcript under `BLAKE3::derive_key("CesCord-v5-HybridPQC-Transcript", ...)` over `client_hello.version`, `client_random`, `x25519_pk`, length prefixed `mlkem768_ek`, `server_hello.version`, `server_random`, `server_x25519_pk`, length prefixed `mlkem768_ct`, `ed25519_vk`, and length prefixed `mldsa65_vk`.
4. Server signs the transcript digest `T` with `Ed25519` and `ML-DSA-65` and sends `ServerHello`.
5. Client derives `composite_identity_fingerprint(ed25519_vk, mldsa65_vk)` under `"CesCord-v5-ServerCompositeIdentity"`, checks it against pinned Server TOFU, verifies both signatures on `T`, and derives `MS = BLAKE3::derive_key("CesCord-v5-X25519-MLKEM768-MasterSecret", ss_classic || client_x25519_pk || server_x25519_pk || ss_pqc || len(mlkem_ct) || T)`.
6. Five 256 bit keyed BLAKE3 labels expand separate directional transport keys: `"c2s_tcp_aead_256"`, `"s2c_tcp_aead_256"`, `"c2s_udp_voice_aead_256"`, `"s2c_udp_voice_aead_256"`, and `"ratchet_rekey_256"`.

Authenticated TCP frames encrypt with `ChaCha20-Poly1305` under AAD `"CCORDTCP" || epoch(u32 LE) || seq(u64 LE)` inside `DirectionalStreamState`, ratcheting via `"cescord_next_key"` and `"cescord_next_chain"` every `REKEY_INTERVAL_FRAMES` (`1 << 20`) or on explicit `RekeyNotice` and `RekeyAck`.

## Identity authentication

User bundles hash all four public keys under `"CesCord-v3-UserCompositeIdentity"`. Login, registration, and token session proofs compute `C = BLAKE3::derive_key("CesCord-v3-AuthBind", T || len(context_label) || context_label || user_fp)` where `context_label` is `register:<username>`, `login:<username>`, or `token:<username>`, signed using both `Ed25519` and `ML-DSA-65` (`crates/crypto/src/auth.rs`). Session tokens hash under `"CesCord-v1-SessionTokenDigest"` prior to server database storage.

## Group epoch chaining

Channel rotations in `crates/crypto/src/group_keys.rs` hash sorted `(user_id, user_fp)` pairs under `"CesCord-v3-ChannelRoster"`. Proposal signatures cover `"CesCord-v3-GroupEpochProposal-Sig"` over `channel_id`, `expected_prev_epoch`, `prev_epoch_hash`, `new_epoch`, `proposer_id`, `proposer_fp`, `roster_hash`, and wrapped envelopes, while `group_proposal_hash(prop)` hashes the full signed proposal under `"CesCord-v4-EpochChainHash"`.

Epoch `1` requires `expected_prev_epoch == 0` and `prev_epoch_hash == [0u8; 32]`. Subsequent epochs require `expected_prev_epoch.checked_add(1) == Some(new_epoch)`, forbid duplicate `recipient_id` values, and bind `prev_epoch_hash == group_proposal_hash(epoch_k)`. Individual secret wrapping uses `"CesCord-v3-GroupKeyWrap-X25519-MLKEM768"` over `ss_classic || ss_pqc || sender_x25519_epk || len(mlkem_ct) || wrap_aad(channel_id, new_epoch, proposer_id, recipient_id, recipient_fp)`. Concurrent server submissions serialize via `EpochsRepo::propose_epoch_cas` returning `Confirmed`, `Collision`, or `ChainMismatch`.

## Channel payloads, attachments, voice, and Safety Numbers

### Chat messages (`e2ee_text.rs`)
Each client connection generates a random 64 bit `sender_instance_id` and derives a 256 bit sender key via `"CesCord-v5-GroupTextSenderKey"` over `(epoch_secret, channel_id, epoch, sender_id, sender_instance_id)`. `ChaCha20-Poly1305` seals `PlainChatContent` with a 48 byte AAD `"CCORDT5!" || channel_id || epoch || sender_id || sender_instance_id || seq`. Live messages pass through a 128 packet sliding `ReplayWindow`.

### File attachments (`e2ee_text.rs`)
Clients sample fresh 256 bit `file_key` and 96 bit `file_nonce` values per upload and encrypt bytes with 25 byte AAD `"CCORDATT4" || channel_id || sender_id`. Ciphertext blobs store by BLAKE3 hash and index per channel inside `BLOB_CHANNELS_TABLE` and `BLOB_REFS_TABLE`, while keys and authenticated filenames ride inside encrypted chat messages.

### Voice audio (`e2ee_voice.rs`)
Inner E2EE frames derive sender keys under `"CesCord-v5-GroupVoiceSenderKey"` and 48 byte AAD `"CCORDV5!" || channel_id || epoch || sender_id || sender_instance_id || seq`, verified by a 128 packet `ReplayWindow`. `ChannelKeyring` and `SharedVoiceCrypto` enforce monotonic `min_live_epoch` floors raised on member kicks. Outer UDP packets protect hops via `UdpVoiceSender` and `UdpVoiceReceiver` using directional ciphers, 8 byte direction tags (`"CCUDPC2S"` or `"CCUDPS2C"`), `AAD = dir_tag || session_id || seq`, `nonce = session_id(u32 LE) || seq(u64 LE)`, and a 128 packet replay window.

### Safety Numbers (`identity.rs`)
Given two 32 byte fingerprints `fp_a` and `fp_b`, `compute_safety_number` orders `(low, high)` canonically and expands `"CesCord-v5-SafetyNumber-XOF"` with rejection sampling (`val < (u32::MAX / 100_000) * 100_000`) into twelve unbiased 5 digit groups.

## Persistence and migrations

Server persistence uses `cescord_server_v5.redb`. Older `v2`, `v3`, and `v4` stores migrate into a `.migrating` staging file before atomic rename, keeping existing data while adding `BANNED_USERS_TABLE`, `BLOB_CHANNELS_TABLE`, and `BLOB_REFS_TABLE`. Server identity keys and attachment files write through temporary files and atomic renames. Initial `AuthOk` snapshots return at most `8` recent epochs per channel, fetching older epochs on demand via `RequestChannelEpochs`.

Client persistence uses `client_trust_v5.redb` with staged upgrades. Peer TOFU entries, user vaults, and `EPOCH_HASHES_TABLE` records scope by server fingerprint (`fp:<hex>`). `EncryptedIdentityVault` saves explicit Argon2id parameters, and local resume tokens seal via Windows DPAPI (`CryptProtectData` with `CesCord-Client-DPAPI-v5`) in `keystore.rs`.
