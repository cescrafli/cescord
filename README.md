# CesCord

**CesCord** is a fast, lightweight, 100% pure-Rust local chat and voice desktop application built with native GPU rendering and **True End-to-End Encryption (E2EE)** backed by Hybrid Classical + Post-Quantum Cryptography.

## Workspace Architecture

CesCord is organized into five decoupled workspace crates plus standalone `cargo-fuzz` targets:

- `crates/proto` (`cescord-proto`) — Wire protocol `v4` definitions for Control, Text E2EE, Blind Voice E2EE, and Hash-Chained Group Epochs with strict bounds (`limits.rs`) and golden wire round-trip tests.
- `crates/crypto` (`cescord-crypto`) — Hybrid PQC transport handshake (`X25519 + ML-KEM-768`, `Ed25519 + ML-DSA-65`), encrypted identity vaults (`Argon2id` + `ChaCha20-Poly1305`), transcript-bound `AuthProof`, Dual-Level TOFU + 60-digit Safety Numbers, hash-chained `GroupEpochProposal`, and channel/sender-isolated E2EE keys.
- `crates/server` (`cescord-server`) — Headless local/LAN server with transactional `redb` `v2/v3 -> v4` migrations, orphan blob GC, bounded rate limiters & Argon2id concurrency semaphores, slow-consumer eviction, CAS + `prev_epoch_hash` chain validation, security audit logging, and a hardened blind UDP voice relay.
- `crates/client-core` (`cescord-client-core`) — Zero-GUI client engine encapsulating Windows DPAPI-sealed session storage (`keystore.rs`), Job-Object-managed local host lifecycle (`KILL_ON_JOB_CLOSE`), structured task cancellation, lock-free atomic SPSC audio rings + `AdaptiveJitterBuffer` + VAD (`audio/`), UTF-8-safe Markdown parsing, and domain controllers (`session_ctrl`, `e2ee_ctrl`, `chat_ctrl`, `voice_ctrl`).
- `crates/client` (`cescord-client`) — Slim native `egui`/`eframe` desktop shell with cached Markdown layout & viewport-culled chat feeds (`ui/cache.rs`, `ui/chat/`), modular sidebars (`ui/sidebar/`), and out-of-band Safety Number verification.
- `fuzz/` — Fuzz targets covering wire framing (`fuzz_protocol`), Markdown parsing (`fuzz_markdown`), transport handshake & UDP AEAD (`fuzz_crypto_transport`), E2EE epochs/messages/vaults (`fuzz_crypto_e2ee`), and IMA-ADPCM audio decoding (`fuzz_audio_codec`).

## Security Documentation

- Threat model & security invariants: [SECURITY.md](SECURITY.md)
- Wire protocol & cryptographic specification: [docs/SPEC.md](docs/SPEC.md)

## Building & Running

Requires Rust (`1.89+`, tested on Windows).

```sh
# Run unit, migration, integration, adversarial E2EE, and in-tree corpus tests
cargo test --workspace

# Run strict lint & formatting checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Build optimized release binaries
cargo build --release --workspace
```

Release executables are produced at:
- `target/release/cescord.exe` — Desktop client (can spawn local `cescord-server.exe` on demand)
- `target/release/cescord-server.exe` — Standalone local/LAN server

### Keyboard Shortcuts

- `Enter` / `Shift+Enter`: Send message / insert newline
- `Up Arrow` (empty composer): Edit your last sent message
- `Ctrl+K`: Quick Switcher
- `Ctrl+Shift+M` / `Ctrl+Shift+D`: Toggle Mute / Deafen
- `Esc`: Close overlays, modals, or cancel reply/edit
