# CesCord

CesCord is a local first text chat and voice application built purely in Rust. The desktop client (`cescord`) targets Windows (`x86_64-pc-windows-msvc` and `x86_64-pc-windows-gnu`), while the core protocol, cryptography, and relay server (`cescord-proto`, `cescord-crypto`, `cescord-server`) build cleanly on both Windows and Linux. Text messages, reply quotes, file attachments, and voice audio remain end to end encrypted using hybrid classical and NIST post quantum cryptography (`X25519` paired with `ML-KEM-768`, and `Ed25519` paired with `ML-DSA-65`).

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
2. `crates/crypto` (`cescord-crypto`) implements typed `CryptoError` errors, the hybrid transport handshake, strict `Ed25519` verification, directional TCP and UDP AEAD streams, `HybridSignedPrekeySecret` generation and verification, single pass `VerifiedEpochProposal` validation, forward secure group epoch wrapping onto peer rotating prekeys, true RAM forward secrecy inside `ChannelKeyring` (which drops raw `ChannelEpochKey` roots immediately after seeding per member ratchets and isolated `VoiceEpochKey` subkeys), `ChatOpContext` domain separation (`New` vs `Edit { message_id, edit_revision }`), portable Argon2id encrypted `.cescord-id` identity backup export and import (`CCIDBKP9`), and passphrase sealed server key helpers (`CCSRVPW9!`).
3. `crates/server` (`cescord-server`) runs the cross platform Windows and Linux relay server organized across modular `connection/` and `text_plane/` directories with typed `StorageError` handling. Windows seals `server_identity.key` strictly with CurrentUser DPAPI (`CCSRVDP9U`) protected by an owner only NTFS SDDL DACL and atomic `MoveFileExW` replacement; Linux enforces `0600` file permissions with optional `CESCORD_SERVER_KEY_PASSPHRASE` (`CCSRVPW9!`) or raw `CCSRVUX9!` and atomic `rename`. The server exposes static UDP binding via `--udp <ADDR:PORT>` (defaulting to TCP IP port `4243`), per IP connection caps (`--max-connections-per-ip`, default `16`), per user orphan blob quotas (`32 MiB`), global blob disk quotas (`--max-blob-disk-mb`, default `2048 MiB`), `300` second orphan TTL with `60` second GC sweeps, `15` minute upload ceilings, secondary `USER_SESSIONS_TABLE`, `CHANNEL_BLOBS_TABLE`, and `ORPHAN_BLOBS_BY_USER_TABLE` indexes, `5 MiB` rotating `JSONL` security audit logs with dropped event recovery summaries, and atomic `cescord_server_v9.redb` migrations from `v2..=v8`.
4. `crates/client-core` (`cescord-client-core`) houses Windows controllers decomposed into `E2eeSessionState`, `HistorySyncState`, `TransferState`, `ModerationState`, and `UiViewState` alongside modular `core/e2ee_ctrl/` handlers. Storage runs on `client_trust_v8.redb` (`CLIENT_SCHEMA_VERSION = 8`) with dual mode forward secrecy (default Archive Mode lazily unseals `EPOCH_SECRETS_DPAPI_TABLE` only inside `spawn_blocking` during history decryption; Strict Ephemeral FS Mode disables and purges all disk epoch secrets). It also handles `AuthOk` prekey reconciliation retries, `ComposerBackup` draft recovery on epoch failure, `Allow LAN Connections` hosting, `.cescord-id` import and export helpers, unbounded reconnect backoff capped at `60` seconds, and pure Rust audio DSP featuring a `31` tap Blackman Harris FIR decimator, cubic Hermite adaptive drift skew (`+/-0.1%`) with a `2` sample lookahead seam buffer, `85 Hz` Butterworth high pass filter, Schmitt hysteresis VAD, Push to Talk hold tail with `10 ms` raised cosine fades and `EndOfSpeech`, and `70..400 Hz` Pitch Overlap Add packet loss concealment.
5. `crates/client` (`cescord-client`) delivers the English `egui` and `eframe` Windows desktop interface with minute bucketed timestamp formatting caches, `Allow LAN Connections` hosting toggle, `.cescord-id` identity backup import on Log In and encrypted export in Account Settings, Strict Ephemeral FS Mode toggle, active local or LAN TCP and UDP port readouts, dynamic `%WINDIR%\Fonts` discovery, invite code onboarding, offline and online member moderation, Quantum Shield prekey rotation and epoch cache purge actions, and optional `smoke-test` gated headless verification.
6. `fuzz` maintains five standalone fuzzing targets seeded with shared deterministic `v9` keys, signed prekeys, ratcheted chat ciphertexts, control frames, and resampling buffers.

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
