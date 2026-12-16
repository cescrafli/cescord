# CesCord

CesCord is a Windows desktop chat and voice app written in Rust. Messages, file attachments, and voice audio are encrypted end to end using classical cryptography paired with post quantum primitives (`X25519` alongside `ML-KEM-768`, and `Ed25519` alongside `ML-DSA-65`).

## Project layout

The repository contains five workspace crates plus a standalone fuzzing package:

1. `crates/proto` (`cescord-proto`) defines the `v5` wire protocol for control frames, encrypted chat payloads, voice packets, and chained group epochs, with size caps in `limits.rs`, strict `postcard::take_from_bytes` decoding, and fixed byte vector golden tests.
2. `crates/crypto` (`cescord-crypto`) handles the hybrid transport handshake, directional TCP and UDP AEAD ciphers (`UdpVoiceSender` and `UdpVoiceReceiver`), Argon2id key vaults with saved cost parameters, transcript bound `AuthProof` login checks, server and peer TOFU checks, 60 digit Safety Numbers, and `GroupEpochProposal` wrapping.
3. `crates/server` (`cescord-server`) runs the local or LAN relay server backed by `redb` (`v5` staging migrations), persistent bans, role hierarchy checks, orphan blob cleanup, sharded handshake and per action rate limiters, Argon2id concurrency caps, nonblocking slow consumer eviction, JSONL audit logging (`security_audit.jsonl`), and supply chain verification against `deny.toml`.
4. `crates/client-core` (`cescord-client-core`) holds core client logic separate from the GUI: Windows DPAPI keystore storage (`keystore.rs`), persisted epoch hash verification (`client_trust_v5.redb`), Win32 Job Object child server management, atomic SPSC audio rings, streaming resampler, sequence ordered jitter buffer, adaptive VAD, WASAPI stream telemetry, Markdown parser, reconnect backoff, and domain controllers.
5. `crates/client` (`cescord-client`) implements the native `egui` and `eframe` desktop interface on OpenGL, storing profile data inside `%LOCALAPPDATA%\CesCord\cescord_data` (`CESCORD_DATA_DIR`), caching decoded images and message layouts, picking files asynchronously, switching WASAPI devices cleanly, and providing both headless UI tests and `--smoke-test-windows` live GPU plus hardware audio verification.
6. `fuzz` holds targets for wire decoding (`fuzz_protocol`), Markdown parsing (`fuzz_markdown`), transport AEAD and handshakes (`fuzz_crypto_transport`), group E2EE and attachments (`fuzz_crypto_e2ee`), and ADPCM plus sample rate resampling (`fuzz_audio_codec`), driven on Windows by a standalone pure Rust mutation runner.

More details live in [SECURITY.md](SECURITY.md) and [docs/SPEC.md](docs/SPEC.md).

## Building and testing

You need Rust 1.89 or newer on Windows (`x86_64-pc-windows-gnu` or `x86_64-pc-windows-msvc`).

```sh
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --workspace
```

You can also run any fuzz target or the live OpenGL plus WASAPI hardware smoke check directly:

```sh
cargo run --manifest-path fuzz/Cargo.toml --bin fuzz_protocol -- --runs=25000
target\release\cescord.exe --smoke-test-windows
```

Release binaries land under `target\release\` as `cescord.exe` for the desktop client and `cescord-server.exe` for the standalone server. Starting local host mode from the desktop app launches `cescord-server.exe` beside it automatically under a `KILL_ON_JOB_CLOSE` Win32 Job Object.

By default, client databases and local vaults live in `%LOCALAPPDATA%\CesCord\cescord_data`. Set `CESCORD_DATA_DIR` to use a custom folder.

## Keyboard shortcuts

When the message composer has focus, `Enter` sends the message, `Shift+Enter` inserts a newline, and `Up Arrow` on an empty box opens your last message to edit. Anywhere in a session, `Ctrl+K` opens the quick switcher, `Ctrl+Shift+M` toggles mute, `Ctrl+Shift+D` toggles deafen, and `Esc` closes open modals, popovers, or active reply and edit bars.
