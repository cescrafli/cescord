# CesCord Security Architecture & Threat Model

CesCord is a local-first desktop chat and voice platform engineered around **True End-to-End Encryption (E2EE)** using Hybrid Classical + Post-Quantum Cryptography (`X25519 + NIST FIPS 203 ML-KEM-768` and `Ed25519 + NIST FIPS 204 ML-DSA-65`).

## 1. Threat Model & Adversary Classes

### T1 — Passive & Active Network Adversary (LAN / Internet / Rogue AP)
- **Capabilities:** Can observe, inject, replay, reorder, delay, truncate, or bit-flip TCP and UDP traffic. Can launch harvest-now-decrypt-later attacks against captured handshake transcripts.
- **Defenses:**
  - Ephemeral Hybrid PQC key exchange (`X25519 + ML-KEM-768`) ensures confidentiality as long as **either** classical X25519 or post-quantum ML-KEM-768 holds.
  - Server `ServerHello` dual-signed with `Ed25519 + ML-DSA-65` over the full transcript hash (`DOMAIN_TRANSCRIPT`), verified against pinned **Server TOFU** keys (`trusted_servers`).
  - Client authentication (`AuthProof`) binds both `Ed25519` and `ML-DSA-65` signatures directly to the active TLS/PQC session `transcript_hash`, thwarting relay and cross-session credential replay.
  - UDP relay requires valid per-session transport AEAD verification (`UdpVoiceCipher::open_packet`) **before** recording `peer_addr`, eliminating blind UDP reflection and session hijacking.

### T2 — Honest-but-Curious Server / Compromised Server Disk
- **Capabilities:** Full read access to `cescord_server_v4.redb`, `attachments/*.bin`, in-memory routing tables, and forwarded TCP/UDP frames.
- **Defenses:**
  - Server never receives channel group secrets, user private signing/KEM keys, plaintext chat payloads, plaintext voice frames, or file decryption keys.
  - Attachment ciphertexts (`CCORDATT4`) bind AAD to `(channel_id, sender_id)`; `file_key` and `file_nonce` travel exclusively inside E2EE channel chat ciphertexts (`PlainChatContent`).
  - Session tokens are stored hashed (`CesCord-v1-SessionTokenDigest`); user passwords use salted `Argon2id` PHC hashes.

### T3 — Actively Malicious / Equivocating Server
- **Capabilities:** Can withhold epochs, attempt concurrent epoch races, try to swap peer public identity bundles, or deliver differing `GroupEpochProposal` trees to Alice vs. Bob (**split-brain equivocation**).
- **Defenses:**
  - **Hash-Chained Group Epochs:** Each `GroupEpochProposal` commits to `prev_epoch_hash = group_proposal_hash(prev_proposal)` under both server storage (`EpochsRepo`) and client validation (`e2ee_ctrl::apply_signed_epoch`). Conflicting or forked branches trigger an immediate client security alert (`equivocation_alerts`) and key rejection.
  - **Proposer Hybrid Signatures & Roster Hash:** Every epoch envelope set is signed with the proposer's `Ed25519 + ML-DSA-65` keys over `roster_hash` and `channel_id`; an attacker or server cannot inject unapproved recipients or alter wrapped keys without breaking verification.
  - **Dual-Level Peer TOFU + Out-of-Band Safety Numbers:** Peer public identity changes raise a hard key-mismatch warning (`PeerTrustDirectory`) and exclude unverified/conflicted keys from new epoch wrapping until explicitly resolved. Users can compare 60-digit symmetric **Safety Numbers** (`compute_safety_number`) out-of-band.
  - **Post-Kick Forward Secrecy & Live Epoch Floor:** Kicking a member revokes active sessions/tokens, triggers channel key rotation excluding the removed user, and raises `min_live_epoch` (`ChannelKeyring` & `SharedVoiceCrypto`) so pre-kick epochs cannot inject live text or voice frames.

### T4 — Offline Local Device Compromise
- **Capabilities:** Physical/backup read access to `%APPDATA%\...\cescord_data\client\client_trust_v4.redb`.
- **Defenses:**
  - Long-term `HybridUserIdentity` private keys are encrypted at rest via `Argon2id + ChaCha20Poly1305` (`EncryptedIdentityVault`, AAD `CesCord-v3-IdentityVault`).
  - Optional auto-login resume secrets are sealed with **Windows DPAPI** (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN` and application entropy `CesCord-Client-DPAPI-v4`) so raw vault keys never sit plaintext inside `redb`.

### T5 — Unauthenticated Flood & Resource Exhaustion (DoS)
- **Defenses:**
  - Strict bounded deserialization (`crates/proto/src/limits.rs`) checks byte lengths before unbounded allocations.
  - Server bounds active connections (`max_connections`), bounds tracked rate-limiter IPs (`max_rate_limit_ips`), limits concurrent `Argon2id` verifications via a `Semaphore` (`max_argon2_concurrent`), evicts slow TCP consumers after sustained backpressure, reaps idle UDP peers (`udp_stale_timeout_secs`), and purges unreferenced orphan attachment blobs (`gc_orphan_blobs`).

## 2. Explicit Scope Boundaries & Non-Goals
- **Metadata Visibility:** The server necessarily observes connection IPs, channel membership, DM peer IDs, sender user IDs, timestamps, typing indicators, voice speaking room membership, and ciphertext lengths/timing (standard metadata in non-mixnet chat/voice architectures).
- **Live Endpoint Compromise:** OS-level spyware running inside the same unlocked desktop session with arbitrary process memory read permissions can inspect active keys while unlocked.
- **No Cloud Key Escrow:** Erasing `user_vaults` or losing both password and local profile makes past E2EE messages unrecoverable by design.

## 3. Verification
- Adversarial cluster suite: `cargo test -p cescord-crypto`, `cargo test -p cescord-server`, `cargo test -p cescord-client-core`
- Bounded fuzz targets (`fuzz/`): `fuzz_protocol`, `fuzz_markdown`, `fuzz_crypto_transport`, `fuzz_crypto_e2ee`, `fuzz_audio_codec`
