# CesCord Security Model

CesCord targets Windows desktop clients and encrypts chat text, file attachments, and voice audio end to end using classical algorithms alongside NIST post quantum primitives (`X25519` paired with `ML-KEM-768` from FIPS 203, and `Ed25519` paired with `ML-DSA-65` from FIPS 204).

## Network attackers

Traffic over LAN or the internet uses an ephemeral `X25519` + `ML-KEM-768` key exchange (`ClientHello` and `ServerHello`, version `5`), keeping sessions confidential as long as either key exchange remains secure. The server signs the complete handshake transcript digest (`CesCord-v5-HybridPQC-Transcript`) with both `Ed25519` and `ML-DSA-65`, and clients pin that composite identity fingerprint under Server TOFU (`trusted_servers`).

Client login and registration (`AuthProof`) bind both `Ed25519` and `ML-DSA-65` signatures directly to the active session `transcript_hash` via `CesCord-v3-AuthBind`, preventing credential replay across sessions. Transport ciphers stay strictly separated by traffic direction across TCP (`c2s_tcp_aead_256` and `s2c_tcp_aead_256`) and UDP (`UdpVoiceSender` and `UdpVoiceReceiver` tagged with `CCUDPC2S` and `CCUDPS2C` plus 128 packet replay windows). Because the UDP relay checks AEAD authentication before recording any peer socket address, outsiders cannot reflect packets or inject noise into active voice rooms.

## Compromised server disk or passive relay

Anyone holding `cescord_server_v5.redb`, `attachments/*.bin`, and server memory still lacks group epoch secrets, user private signing or KEM keys, message plaintexts, voice audio, and attachment decryption keys. Chat and voice encryption derive fresh per session sender keys mixed with a random CSPRNG `sender_instance_id` (`ChannelKeyring`), avoiding `(key, nonce)` reuse even if sequence numbers restart after reconnecting.

File attachments seal bytes with `CCORDATT4` AEAD authenticated data bound to `(channel_id, sender_id)`. Server storage isolates attachment permissions per channel inside `BLOB_CHANNELS_TABLE` so identical digests uploaded in separate rooms cannot cross ACL boundaries. Decryption keys stay inside `PlainChatContent.attachment`, and the client reads filenames and MIME types exclusively from that authenticated payload instead of trusting server headers. Session tokens are hashed before storage (`CesCord-v1-SessionTokenDigest`), and account passwords use salted `Argon2id` PHC hashes.

## Equivocating or malicious server

To stop a dishonest server from delivering forked `GroupEpochProposal` chains to different members, every proposal commits to `prev_epoch_hash = group_proposal_hash(prev_proposal)`. Clients store verified epoch hashes across restarts in `client_trust_v5.redb` (`EPOCH_HASHES_TABLE`), enforce chain continuity on live frames (`apply_signed_epoch_with_mode`), queue early epochs in `pending_epochs`, and fetch missing history through `RequestChannelEpochs`. On an initial snapshot load with no local history for a channel, the client pins the earliest returned epoch as a TOFU anchor and verifies the rest of the chain forward. Any conflicting digest adds a warning to `equivocation_alerts`.

Every epoch rotation carries `Ed25519` and `ML-DSA-65` signatures from the proposer over `roster_hash`, checked `+1` epoch numbers (`checked_add`), and duplicate free recipients. The server rejects guild rotations submitted by `Warga` accounts that drop active members. Peer public bundles isolate per pinned server fingerprint (`fp:<hex>`). Key changes raise a `KeyMismatch` alert in `PeerTrustDirectory`, clear any saved Safety Number verification for that peer, and withhold new epoch keys from the conflicted identity until accepted explicitly. Symmetric 60 digit Safety Numbers (`CesCord-v5-SafetyNumber-XOF`) can be checked out of band inside both member lists and DM headers.

Kicking a member writes a persistent ban row into `BANNED_USERS_TABLE` blocking password and token logins until `KetuaTongkrongan` sends `UnbanUser`, disconnects live sessions, elects the lowest active UID to rotate shared channels without the removed account, and advances `min_live_epoch` across text and voice keyrings.

## Local device access

Client trust databases and vaults live in `%LOCALAPPDATA%\CesCord\cescord_data\client\client_trust_v5.redb`. Long term user identity secrets sit encrypted in `EncryptedIdentityVault` (`CesCord-v5-IdentityVault-PW`) under `Argon2id` and `ChaCha20-Poly1305` with stored `(m_cost_kib, t_cost, p_cost)` parameters. Saved auto login resume credentials (`sealed_token` and `sealed_auto_key`) are sealed solely via **Windows DPAPI** (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN` and application entropy `CesCord-Client-DPAPI-v5`) inside `keystore.rs` so raw resume keys never touch disk unencrypted.

## Denial of service limits and scope boundaries

Wire decoders enforce explicit caps in `crates/proto/src/limits.rs` (`MAX_PREAUTH_FRAME_LEN`, `MAX_AUTH_FRAME_LEN`, `MAX_SERVER_FRAME_LEN`), reject trailing garbage bytes via `postcard::take_from_bytes`, and check string sizes, recipient limits, upload chunks, and PCM sample rates (`8_000` to `96_000` Hz). The server caps unauthenticated sockets (`max_connections`), closes stalled or idle streams, limits handshakes across 16 shards (`HandshakeRateLimiter`), rate limits text plane and attachment actions, bounds concurrent Argon2id hashes, allocates upload buffers lazily, drops slow consumers without stalling rooms, expires idle UDP room limiters, caps initial login snapshots at `8` epochs per channel, logs security events to `security_audit.jsonl`, and sweeps orphan attachment files.

By design, the server still sees transport metadata including client IP addresses, channel rosters, DM peer IDs, timestamps, typing indicators, voice room presence, and ciphertext sizes. Plain `MessageBody::SystemNotice` frames originate from the server and display as server notices. Spyware inside an unlocked Windows session can inspect keys currently in process memory, and wiping local vaults without a password leaves historical messages unrecoverable.

## Verification

Unit, migration, lifecycle, DoS, `deny.toml` license plus source checks across Windows targets (`supply_chain_policy`), headless UI plus subprocess tests (`headless_ui_and_host_smoke`), and adversarial E2EE suites run under `cargo test --workspace`. Live OpenGL GPU rendering and physical WASAPI microphone/speaker streaming run via `cescord.exe --smoke-test-windows`, and all five fuzz targets run directly under `fuzz/`.
