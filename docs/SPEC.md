# CesCord Wire & Cryptographic Protocol Specification (`PROTOCOL_VERSION = 4`)

## 1. Framing & Bounded Serialization
All structured messages use `postcard` canonical compact encoding wrapped in bounded length-prefixed frames enforced in `crates/proto/src/limits.rs`:

| Constant | Value | Scope |
| --- | --- | --- |
| `PROTOCOL_VERSION` | `4` | `ClientHello.version` and `ServerHello.version` |
| `MAX_PREAUTH_FRAME_LEN` | `16 KiB` | Unauthenticated `ClientHello` / `ServerHello` |
| `MAX_AUTH_FRAME_LEN` | `256 KiB` | Client -> Server authenticated control frames & chunks |
| `MAX_SERVER_FRAME_LEN` | `9 MiB` | Server -> Client snapshot & attachment download frames |
| `MAX_ATTACHMENT_BYTES` | `8 MiB` | Plaintext / ciphertext attachment limit |
| `MAX_UDP_PACKET_LEN` | `1200 B` | Transport AEAD UDP packet ceiling |
| `MAX_CIPHERTEXT_MSG_LEN` | `8 KiB` | E2EE chat ciphertext ceiling |
| `MAX_MEMBERS_PER_EPOCH` | `128` | Max wrapped KEM recipients per `GroupEpochProposal` |
| `MAX_BLOBS_PER_MESSAGE` | `4` | Max attachment hashes linked per message row |

Decoders validate frame bounds **prior** to allocation and reject trailing garbage or oversized vector length varints (verified by `crates/proto/tests/golden_wire.rs`).

## 2. Transport Handshake & Key Schedule (`crates/crypto/src/transport.rs`)
1. Client sends `ClientHello { version: 4, client_random[32], x25519_pk[32], mlkem768_ek }`.
2. Server validates FIPS 203 `EncapsulationKey::<MlKem768>::new(...)`, computes `ss_classic = X25519(sk_s, pk_c)` (rejecting all-zero shared secrets) and `(mlkem_ct, ss_pqc) = ML-KEM-768::Encapsulate(mlkem768_ek)`.
3. Transcript digest:
   - `T = BLAKE3::derive_key("CesCord-v3-HybridPQC-Transcript", len_prefixed(ClientHello || ServerHello_keys))`
4. Server signs `T` with both `Ed25519` and `ML-DSA-65`, returning `ServerHello`.
5. Client checks `composite_identity_fingerprint(ed25519_vk, mldsa65_vk)` against **Server TOFU** (`CesCord-v1-ServerCompositeIdentity`), verifies both classical and PQ signatures on `T`, and derives directional transport keys:
   - `MS = BLAKE3::derive_key("CesCord-v3-X25519-MLKEM768-MasterSecret", ss_classic || pk_c || pk_s || ss_pqc || mlkem_ct || T)`
   - Expanded keys: `"c2s_tcp_aead_256"`, `"s2c_tcp_aead_256"`, `"udp_voice_aead_256"`, `"ratchet_rekey_256"`.
6. TCP framing uses ChaCha20-Poly1305 with AAD `"CCORDTCP" || epoch(u32 LE) || seq(u64 LE)` and automatic key ratcheting every `REKEY_INTERVAL_FRAMES` (`1 << 20`) or explicit `RekeyNotice`/`RekeyAck`.

## 3. Transcript-Bound Identity Authentication (`crates/crypto/src/auth.rs`)
- User identity fingerprint: `BLAKE3::derive_key("CesCord-v3-UserCompositeIdentity", len_prefixed_keys)`.
- Challenge digest: `C = BLAKE3::derive_key("CesCord-v3-AuthBind", T || context_label || user_fp)` where `context_label` is `register:<username>`, `login:<username>`, or `token:<username>`.
- Client signs `C` with both `Ed25519` and `ML-DSA-65`.

## 4. Hash-Chained Group E2EE Epochs (`crates/crypto/src/group_keys.rs`)
- Roster digest: `roster_hash = BLAKE3::derive_key("CesCord-v3-ChannelRoster", sorted (user_id || user_fp)...)`.
- Proposal chain digest:
  - `body = BLAKE3::derive_key("CesCord-v3-GroupEpochProposal-Sig", channel_id || expected_prev_epoch || prev_epoch_hash || new_epoch || proposer_id || proposer_fp || roster_hash || envelopes...)`
  - `group_proposal_hash(prop) = BLAKE3::derive_key("CesCord-v4-EpochChainHash", body || ed25519_sig || mldsa65_sig)`
- Genesis epoch (`expected_prev_epoch == 0`, `new_epoch == 1`) requires `prev_epoch_hash == [0u8; 32]`.
- Every subsequent epoch `k -> k + 1` requires `prev_epoch_hash == group_proposal_hash(epoch_k)`.
- Each recipient receives the 256-bit epoch secret wrapped under `BLAKE3::derive_key("CesCord-v3-GroupKeyWrap-X25519-MLKEM768", ss_x25519 || ss_mlkem || channel_id || epoch || recipient_id || recipient_fp)`.
- Concurrent proposals race safely through atomic server Compare-And-Swap (`EpochsRepo::propose_epoch_cas`):
  - `Confirmed(SignedGroupEpoch)`
  - `Collision(active_SignedGroupEpoch)` -> client converges and rotates from `active_epoch` if needed
  - `ChainMismatch(reason)` -> rejected if `prev_epoch_hash` forks or invalidates chain continuity

## 5. Channel Message, Attachment & Voice E2EE
- **Text Encryption (`e2ee_text.rs`):** Sender-isolated 256-bit key derived via `CesCord-v3-GroupTextSenderKey` over `(channel_id, epoch, sender_id)`; ChaCha20-Poly1305 AEAD binds AAD `"CCORDT3!" || channel_id || epoch || sender_id || sender_seq`.
- **Attachment Encryption (`e2ee_text.rs`):** Random 256-bit `file_key` + 96-bit `file_nonce` seal blob under AAD `"CCORDATT4" || channel_id || sender_id`. Only BLAKE3 ciphertext hashes sit in `attachments` and `msg_blobs`; keys ride strictly inside `PlainChatContent.attachment`.
- **Voice Encryption (`e2ee_voice.rs`):**
  - Inner E2EE layer: `"CesCord-v3-GroupVoiceSenderKey"` + AAD `"CCORDV3A" || channel_id || epoch || sender_id || seq`; verified against 128-packet sliding `ReplayWindow`.
  - Outer transport AEAD (`UdpVoiceCipher`): `session_id (8B) || counter (8B) || ChaCha20Poly1305(payload, AAD = header)`. Server decrypts outer layer only, stamps server-authenticated `sender_id` and `voice_channel`, enforces peer + room token buckets, and forwards blindly.
- **Post-Kick Enforcement:** Both `ChannelKeyring` and `SharedVoiceCrypto` enforce monotonic `min_live_epoch` floors raised whenever a channel member is removed.
- **Safety Numbers (`identity.rs`):** Order-independent canonical comparison of two 32-byte user fingerprints via `"CesCord-v4-SafetyNumber-A"` & `"CesCord-v4-SafetyNumber-B"` producing twelve 5-digit verification groups (60 digits total).

## 6. Storage & Migrations
- **Server (`cescord_server_v4.redb`):** Auto-migrates legacy `v2`/`v3` stores atomically (`v2` plaintext user messages purged while system notices preserved; unchained `v3` epochs reset cleanly for `v4` hash chaining). Orphan unreferenced blobs older than `orphan_blob_ttl_ms` are reaped on startup and after message deletion.
- **Client (`client_trust_v4.redb`):** Stores pinned server fingerprints, peer fingerprints, out-of-band verified Safety Numbers (`verified_safety_numbers`), Argon2id `EncryptedIdentityVault`s, and Windows DPAPI-sealed auto-login keys (`sealed_auto_key`).
