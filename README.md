# CesCord

**CesCord** is a fast, lightweight, 100% pure-Rust local chat and voice desktop application built with native GPU rendering and **True End-to-End Encryption (E2EE)** backed by Hybrid Classical + Post-Quantum Cryptography.

## Workspace Architecture

CesCord is organized into four decoupled workspace crates plus fuzz targets:

- `crates/proto` (`cescord-proto`) — Separated Control, Text E2EE, Blind Voice E2EE, and Group Epoch wire definitions with bounded deserialization.
- `crates/crypto` (`cescord-crypto`) — Hybrid PQC transport handshake (`X25519 + ML-KEM-768`, `Ed25519 + ML-DSA-65`), encrypted local identity vaults (`Argon2id` + `ChaCha20-Poly1305`), transcript-bound `AuthProof`, Dual-Level TOFU (server & peer verification), and per-channel E2EE Group Epoch keys with sender-isolated subkeys.
- `crates/server` (`cescord-server`) — Lightweight headless server (zero GUI/audio dependencies) with transactional `redb` schema migrations (`v2 -> v3`), separated repositories, rate limiting, atomic CAS group epoch synchronization, and a blind zero-knowledge UDP voice relay.
- `crates/client` (`cescord-client`) — Native `egui`/`eframe` GPU desktop client with separated local trust store, decoupled TCP text / UDP voice clients, WASAPI 24 kHz IMA-ADPCM voice engine, and UTF-8-safe Markdown parser.
- `fuzz/` — Fuzz targets for bounded protocol codecs (`fuzz_protocol`) and Markdown parsing (`fuzz_markdown`).

## Building & Running

Requires Rust (`1.89+`, tested on `1.100.1`).

```sh
# Run unit, migration, adversarial E2EE, and in-tree fuzz tests across all crates
cargo test --workspace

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
