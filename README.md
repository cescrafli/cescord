# CesCord

CesCord is a local first text chat and voice application built in Rust. The desktop client (`cescord`) targets Windows (`x86_64-pc-windows-msvc` and `x86_64-pc-windows-gnu`), while the core protocol, cryptography, and relay server (`cescord-proto`, `cescord-crypto`, `cescord-server`) build cleanly on both Windows and Linux. The protocol, application cryptography, UI, and audio DSP pipeline contain no external C VoIP, codec, or TLS libraries (`libopus`, `FFmpeg`, `libsodium`, `OpenSSL`), while `blake3` retains its built in SIMD and assembly acceleration for high throughput hashing. Text messages, reply quotes, file attachments, and voice audio remain end to end encrypted using hybrid classical and NIST post quantum cryptography (`X25519` paired with `ML-KEM-768`, and `Ed25519` paired with `ML-DSA-65`).

## Architecture overview

The diagram below traces the Windows desktop client, local or LAN relay server, protected storage, and pure Rust audio pipeline.

```mermaid
flowchart LR
    subgraph Client["cescord (Windows Desktop App)"]
        UI["egui / eframe OpenGL UI"]
        Core["cescord-client-core (Controllers, Prekeys, Ratchet, Trust DB)"]
        NetTCP["TCP Control & Chat Transport"]
        NetUDP["UDP Voice Transport"]
        Audio["VoiceAudioSink -> Mixer -> WASAPI"]
    end

    subgraph Security["Hybrid Crypto & Protected Storage"]
        PQ["X25519 + ML-KEM-768 / Ed25519 + ML-DSA-65"]
        StoreSec["Windows DPAPI + SDDL / Linux 0600 + redb"]
    end

    subgraph Server["cescord-server (Windows & Linux Relay)"]
        Relay["TCP Plane + Room Indexed UDP Forwarder"]
        Store["cescord_server_v9.redb + Encrypted Blobs"]
    end

    UI <-->|"WakeupSlot + State"| Core
    Core --- PQ
    Core --- StoreSec
    Core <--> NetTCP
    NetTCP <-->|"ChaCha20-Poly1305"| Relay
    Relay <-->|"ChaCha20-Poly1305"| NetUDP
    NetUDP -->|"Direct bypass"| Audio
    Relay <--> Store
```

## Workspace layout

The repository contains five private workspace crates (`publish = false`) plus a standalone fuzzing crate under `fuzz`, with All Rights Reserved and no external license file:

1. `crates/proto` (`cescord-proto`) defines the `v9` wire protocol (`PROTOCOL_VERSION = 9`), typed `ProtoError` validation errors via `thiserror`, English domain enums (`Role::{Owner, Moderator, Member}`, `ChannelKind::{Text, Voice, DirectMessage}`, `ReactionKind::{Quack, Laugh, Sleep, Fire}`, `SoundEffect::{Quack, SadHorn, Boing, QuantumZap}`), `SignedPrekeyBundle` and `WrappedMemberKey` with prekey identifiers, bounded symmetric ratchet constants (`MAX_RATCHET_STEPS_PER_EPOCH = 4096`, `SOFT_ROTATE_RATCHET_THRESHOLD = 3840`), `EncryptedChatPayload` carrying sender signed `edit_revision` and `signed_at_unix_ms` (dropping `sender_instance_id`), `ZeroizeOnDrop` attachment key secrets, `SecretToken` credential wrappers, `VoicePayloadKind::EndOfSpeech`, `ScopedActionError`, invite code and ban list control frames, and `Role::can_moderate_target` hierarchy checks enforced strictly through `postcard::take_from_bytes`.
2. `crates/crypto` (`cescord-crypto`) implements typed `CryptoError` errors, the hybrid transport handshake, checked `DirectionalStreamState` rekey epoch progression (rejecting `u32` wraparound with `RatchetExhausted`), strict `Ed25519` verification, directional TCP and UDP AEAD streams, compile time `ZeroizeOnDrop` assertions for cached expanded private key fields, documented nonce key isolation invariants, `HybridSignedPrekeySecret` generation and verification with `Arc` O(1) cloning, `PeerTrustDirectory` validation rejecting invalid public keys and conflicting prekey swaps under the same identifier, single pass `VerifiedEpochProposal` validation, forward secure group epoch wrapping onto peer rotating prekeys, true RAM forward secrecy inside `ChannelKeyring` (which drops raw `ChannelEpochKey` roots immediately after seeding per member ratchets and isolated `VoiceEpochKey` subkeys without dead voice state), `ChatOpContext` domain separation (`New` vs `Edit { message_id, edit_revision }`), portable Argon2id encrypted `.cescord-id` identity backup export and import (`CCIDBKP9`), and passphrase sealed server key helpers (`CCSRVPW9!`).
3. `crates/server` (`cescord-server`) runs the cross platform Windows and Linux relay server organized across modular `connection/` and `text_plane/` directories with active typed `StorageError` handling across all repositories and sanitized `user_message` client responses. It enforces strict one account per device session takeover serialized behind per user login locks (rechecking ban status inside both Phase 2 write transactions and post lock admission, checking `BANNED_USERS_TABLE` across message repository writes, atomically banning and revoking sessions in one transaction, evicting prior TCP and UDP sessions with a replacement notice, and rotating tokens on both password and token login), prioritizes active accounts ahead of recent banned accounts (`signed_prekey: None`) inside `256` user snapshots and caps `toggle_reaction` at `128` reactors after pruning banned or deleted accounts, verifies `recipient_fp` and server recorded active or grace `recipient_prekey_id` (`user_prekey_timestamps`, failing closed for legacy entries without server timestamps) inside both Phase 1 and Phase 2 of `EpochsRepo::propose_epoch_cas`, verifies `ML-DSA-65` prekey signatures outside the global write lock, drops global `udp_rooms` and `udp_peers` locks before any UDP AEAD, codec, or fan out work, exposes pure synchronous framing, upload reassembly, and UDP relay step helpers shared identically between production and fuzz targets plus an additive in memory `redb` `fuzzing` feature backend, guards blob creation and orphan disk sweeps with `16` sharded filesystem locks while verifying `BLAKE3` digests on same size existing files, deduplicates freed blobs via `HashSet` on channel deletion, uses fail closed `CREATE_NEW` owner only NTFS SDDL DACLs on Windows (retrying at most three times only on existing file collisions without deleting prior files), gates `tokio/signal` behind the default `cli-signal` feature, and logs `peer_ip` on authentication failures. It enforces `64` guild and `384` non DM guild channel caps (`512` visible channels via three tier active DM prioritization and newest first banned DM fallback), validates bilateral ban status on `open_or_create_dm`, scales `MAX_CHUNKS_PER_UPLOAD` proportionally up to `512` while charging invalid chunks against the token bucket, checks `sent_bytes` during streaming downloads, rechecks live channel existence inside `store_blob`, serializes `SetUserRole` behind per user login locks while refreshing authoritative roles inside `verify_active_login_admissible`, and acquires `udp_rooms` and `udp_peers` locks separately without nesting. Windows seals `server_identity.key` strictly with CurrentUser DPAPI (`CCSRVDP9U`, checked `u32` lengths and zeroizing buffers before `LocalFree`) and atomic `MoveFileExW` replacement; Linux enforces `0600` file permissions with randomized temp files, optional `CESCORD_SERVER_KEY_PASSPHRASE` (`CCSRVPW9!`), or raw `CCSRVUX9!` and warns on stderr when unencrypted. The server exposes static UDP binding via `--udp <ADDR:PORT>` (defaulting to TCP IP port `4243`), per IP connection caps (`--max-connections-per-ip`, default `16`), per user orphan blob quotas (`--max-orphan-user-mb`, default `32 MiB`), global blob disk quotas (`--max-blob-disk-mb`, default `2048 MiB`), `300` second orphan TTL with `60` second GC sweeps, `15` minute upload ceilings, `4 MiB` `MAX_SERVER_FRAME_LEN`, lazily reopened `5 MiB` rotating `JSONL` security audit logs flushed gracefully on shutdown, and atomic `cescord_server_v9.redb` migrations from `v2..=v8`.
4. `crates/client-core` (`cescord-client-core`) isolates cross platform pure Rust `markdown_parser`, strict `image_guard` (`image-decode` feature), and audio DSP modules (`codec`, `jitter`, `ringbuf`, `synth`, `vad`) behind explicit `image-decode` and `desktop-runtime` features so Linux nightly `libFuzzer` runs every fuzz target cleanly without audio or GUI dependencies, while Windows runtime modules house controllers, bounded byte budgeted priority and worker event channels (`16 MiB` data and worker caps with lone item allowance, non blocking UI sends, and `10 s` TCP backpressure disconnects), networking, WASAPI audio (rejecting unsupported sample rates outside `8..=96 kHz` explicitly and surfacing startup errors in the UI banner and Voice and Audio settings tab), and storage. Inline image previews verify raw `PNG` and `JPEG` magic headers before decoding via `image_guard` (`Limits` attached prior to `into_dimensions`, `72 MiB` allocation limits, `2` concurrent decode permits), resizing large frames to `1024` pixels prior to `.into_rgba8()`, while caching decrypted downloads inside a `32 MiB` / `32` item `Zeroizing<Vec<u8>>` ring without cloning `8 MiB` buffers during preview decode and expiring stale decrypt or decode entries after `60` seconds. Storage runs on `client_trust_v8.redb` (`CLIENT_SCHEMA_VERSION = 8`) with `staging:fp:<hex>` registration vault protection (refusing overwrites of existing accounts, promoting atomically on `AuthOk`, discarding on `AuthError`, and recovering after mid packet drops), `CCPKR2` prekey rings storing `owner_fp` and per entry backup import taint (refusing cross identity merges, blocking `SenderChainState` on epochs unwrapped via imported prekeys, and rotating imported prekeys once on first login), fail closed `redb` loading on login, immutable `save_epoch_records_batch` hash pinning refusing conflicting overwrites, permanently pinned session `epoch_hashes` and `epoch_prev_hashes` in RAM (evicting only `epoch_rosters`), zeroizing DPAPI keystore buffers, atomic edit ledger comparisons, dual mode forward secrecy (Archive Mode and Strict Ephemeral FS Mode), panic safe `persist_lock` serialization, single pass epoch signature verification, lazy rotate on send (passive channel switching never rotates epochs), double locked nonce reuse immunity across restarts and `EpochCollision`, fatal disconnect on post auth `AuthOk` or `AuthError` frames, terminal `AuthError` handling that clears revoked saved tokens and stops reconnection loops, Windows `WSAECONNRESET` UDP receive resilience, unified `active_target` voice state with per channel pruning (voice channels only) and per peer signature rate limiting, unbounded multi step reconnect backoff capped at `60` seconds, and pure Rust audio DSP with smooth lookahead draining, `5 ms` mute fade outs, and attenuated PLC recovery crossfades.
5. `crates/client` (`cescord-client`) delivers the English `egui` and `eframe` (keeping `accesskit` for screen readers while removing `persistence` and `ron`) Windows desktop interface with two step TOFU mismatch confirmation (locking form inputs while connecting, carrying immutable addresses on `TofuMismatch`, displaying the true on disk pinned key alongside full grouped `64` hex character fingerprints, out of band verification checkbox, neutral `6` hex prefix placeholder, and exact `expected_override_fp` pinned to `conflict.addr` before override unlocks), `UiCaches` cleanup on disconnect or logout, `128` bit BLAKE3 FIFO markdown caches, timezone aware `Arc<str>` timestamp caches, `Allow LAN Connections` hosting with automatic local server restart on toggle, non blocking async `.cescord-id` import on Log In and zeroizing async export in Account Settings, dismissible status banners inside Settings, read only Banned Users visibility for Moderators, multiline inline editing (`Enter` saves, `Shift+Enter` inserts newline), zero allocation ASCII search, idle voice power savings, invite code onboarding, Quantum Shield prekey rotation and epoch cache purge actions, and optional `smoke-test` gated verification.
6. `fuzz` maintains nine coverage capable fuzzing targets (`fuzz_protocol`, `fuzz_markdown`, `fuzz_crypto_transport`, `fuzz_crypto_e2ee`, `fuzz_audio_codec`, `fuzz_image_decode`, `fuzz_server_framing`, `fuzz_server_voice_relay`, and `fuzz_server_storage`; `fuzz/Cargo.lock` tracked with `SHA-256` checksum parity against `Cargo.lock` and free of `cpal`, `alsa-sys`, `ron`, `tiff`, `signal-hook-registry`, `egui`, and `eframe`) with per target seed synthesis (`seeds_for_target` and `write_seed_corpus`) feeding both Windows standalone fuzzers and Linux nightly `libFuzzer` with valid deterministic `v9` keys, pre auth and ratcheted post auth TCP frames, upload reassembly leases, C2S UDP voice relay packets, signed in memory CAS epoch proposals across Channel `#3` genesis and Channel `#2` rotation, seeded Owner encrypted message `(2, 3)` enabling Mode 1 edits alongside all three actor roles (Owner, Member, Banned), `MESSAGES_TABLE` legacy migrations, and `PNG`/`JPEG`/`TIFF` image fixtures.

Further cryptographic and threat model details appear in [SECURITY.md](SECURITY.md) and [docs/SPEC.md](docs/SPEC.md).

## Building, benchmarking, and testing

Building the desktop client requires Rust 1.89 or newer on Windows (`x86_64-pc-windows-msvc` or `x86_64-pc-windows-gnu`). The protocol, cryptography, and relay server crates also build and pass unit and integration tests on Linux (`x86_64-unknown-linux-gnu`).

```sh
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo build --release --workspace
cargo deny check advisories bans sources licenses
```

To run the standalone server on a custom TCP and static UDP port pair for LAN or VPS hosting:

```sh
cescord-server --tcp 0.0.0.0:4242 --udp 0.0.0.0:4243 --data ./cescord_data --name "My Server"
```

To execute micro benchmarks, standalone fuzz targets, or live Windows OpenGL and audio hardware smoke checks:

```sh
cargo bench -p cescord-crypto
cargo bench -p cescord-client-core
cargo run --manifest-path fuzz/Cargo.toml --release --bin fuzz_protocol -- --runs=25000
cargo run --release -p cescord-client --features smoke-test -- --smoke-test-windows
```

Release compilation produces `target\release\cescord.exe` for the Windows desktop client and `target\release\cescord-server.exe` (or `cescord-server` on Linux) for the relay server. All Rights Reserved.

## Keyboard shortcuts

Inside the message composer, `Enter` sends, `Shift+Enter` inserts a newline, and `Up Arrow` on an empty field opens editing for your most recent message. Anywhere during a session, `Ctrl+K` opens the quick switcher, `Ctrl+Shift+M` toggles microphone mute, `Ctrl+Shift+D` toggles deafen, and `Esc` dismisses active modals, popovers, replies, or edits.
