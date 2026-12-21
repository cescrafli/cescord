use cescord_crypto::identity::{format_fingerprint_hex, format_fingerprint_short};
use cescord_server::{ServerConfig, ServerLimits, start_server};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::sync::oneshot;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut bind_addr = "127.0.0.1:4242".to_string();
    let mut udp_bind_arg: Option<String> = std::env::var("CESCORD_UDP_BIND")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut data_dir = PathBuf::from("cescord_data").join("server");
    let mut server_name = "CesCord Local Server".to_string();
    let mut fallback_port = false;
    let mut parent_stdin_watchdog = false;
    let mut has_tcp_flag = false;
    let mut has_data_flag = false;
    let mut initial_invite_code: Option<String> = None;
    let mut allow_open_registration = false;
    let mut limits = ServerLimits::default();

    let mut pos = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--tcp" if i + 1 < args.len() => {
                bind_addr = args[i + 1].clone();
                has_tcp_flag = true;
                i += 2;
            }
            "--udp" if i + 1 < args.len() => {
                udp_bind_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--data" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                has_data_flag = true;
                i += 2;
            }
            "--name" if i + 1 < args.len() => {
                server_name = args[i + 1].clone();
                i += 2;
            }
            "--max-connections" if i + 1 < args.len() => {
                if let Ok(v) = args[i + 1].parse::<usize>() {
                    limits.max_connections = v.max(1);
                }
                i += 2;
            }
            "--max-connections-per-ip" if i + 1 < args.len() => {
                if let Ok(v) = args[i + 1].parse::<usize>() {
                    limits.max_connections_per_ip = v.max(1);
                }
                i += 2;
            }
            "--max-argon2" if i + 1 < args.len() => {
                if let Ok(v) = args[i + 1].parse::<usize>() {
                    limits.max_argon2_concurrent = v.max(1);
                }
                i += 2;
            }
            "--max-rate-limit-ips" if i + 1 < args.len() => {
                if let Ok(v) = args[i + 1].parse::<usize>() {
                    limits.max_rate_limit_ips = v.max(64);
                }
                i += 2;
            }
            "--udp-timeout-secs" if i + 1 < args.len() => {
                if let Ok(v) = args[i + 1].parse::<u64>() {
                    limits.udp_stale_timeout_secs = v.max(5);
                }
                i += 2;
            }
            "--orphan-ttl-ms" if i + 1 < args.len() => {
                if let Ok(v) = args[i + 1].parse::<u64>() {
                    limits.orphan_blob_ttl_ms = v.max(10_000);
                }
                i += 2;
            }
            "--max-blob-disk-mb" if i + 1 < args.len() => {
                if let Ok(v) = args[i + 1].parse::<u64>() {
                    limits.max_total_blob_disk_bytes = v.max(8) * 1024 * 1024;
                }
                i += 2;
            }
            "--invite-code" if i + 1 < args.len() => {
                initial_invite_code = Some(args[i + 1].clone());
                i += 2;
            }
            "--max-upload-ram-mb" if i + 1 < args.len() => {
                if let Ok(v) = args[i + 1].parse::<usize>() {
                    limits.max_global_upload_inflight_bytes = v.max(8) * 1024 * 1024;
                }
                i += 2;
            }
            "--allow-open-registration" => {
                allow_open_registration = true;
                i += 1;
            }
            "--fallback-port" => {
                fallback_port = true;
                i += 1;
            }
            "--parent-stdin-watchdog" => {
                parent_stdin_watchdog = true;
                i += 1;
            }
            other => {
                pos.push(other.to_string());
                i += 1;
            }
        }
    }
    if !has_tcp_flag && let Some(a) = pos.first() {
        bind_addr = a.clone();
    }
    if !has_data_flag && let Some(d) = pos.get(1) {
        data_dir = PathBuf::from(d);
    }

    let tcp_bind: SocketAddr = match bind_addr.parse() {
        Ok(addr) => addr,
        Err(e) => {
            let _ = writeln!(
                std::io::stderr(),
                "Invalid TCP bind address ('{bind_addr}'): {e}"
            );
            std::process::exit(1);
        }
    };
    let udp_bind: SocketAddr = match udp_bind_arg {
        Some(ref raw) => match raw.parse() {
            Ok(addr) => addr,
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "Invalid UDP bind address ('{raw}'): {e}");
                std::process::exit(1);
            }
        },
        None => SocketAddr::new(tcp_bind.ip(), 4243),
    };

    let cfg = ServerConfig {
        tcp_bind,
        udp_bind,
        data_dir: data_dir.clone(),
        server_name: server_name.clone(),
        limits: limits.clone(),
        initial_invite_code: initial_invite_code.clone(),
        allow_open_registration,
    };

    let mut handle = match start_server(cfg).await {
        Ok(h) => h,
        Err(err) if fallback_port => {
            let fallback_cfg = ServerConfig {
                tcp_bind: SocketAddr::new(tcp_bind.ip(), 0),
                udp_bind: SocketAddr::new(udp_bind.ip(), 0),
                data_dir: data_dir.clone(),
                server_name,
                limits,
                initial_invite_code,
                allow_open_registration,
            };
            match start_server(fallback_cfg).await {
                Ok(h) => h,
                Err(e) => {
                    let _ = writeln!(
                        std::io::stderr(),
                        "Failed to start cescord-server: {err} / {e}"
                    );
                    std::process::exit(1);
                }
            }
        }
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "Failed to start cescord-server: {err}");
            std::process::exit(1);
        }
    };

    // Never use `println!` so closing parent stdout pipe never triggers a BrokenPipe panic.
    let mut stdout = std::io::stdout();
    let _ = writeln!(
        stdout,
        "CESCORD_READY tcp={} udp={} fp={}",
        handle.tcp_addr,
        handle.udp_port,
        format_fingerprint_hex(&handle.fingerprint)
    );
    let _ = stdout.flush();

    let _ = writeln!(
        stdout,
        "=== CesCord Server (100% Rust | True E2EE v9 Hybrid PQC) ==="
    );
    let _ = writeln!(stdout, "TCP Control : {}", handle.tcp_addr);
    let _ = writeln!(stdout, "UDP Voice   : {}", handle.udp_port);
    let _ = writeln!(stdout, "Data Folder : {}", data_dir.display());
    let _ = writeln!(
        stdout,
        "Fingerprint : {} (Ed25519 + NIST ML-DSA-65)",
        format_fingerprint_short(&handle.fingerprint)
    );
    let _ = writeln!(stdout, "Press Ctrl+C to shut down the server.");
    let _ = stdout.flush();

    let (stdin_eof_tx, stdin_eof_rx) = oneshot::channel::<()>();
    if parent_stdin_watchdog {
        std::thread::Builder::new()
            .name("cescord-stdin-watchdog".into())
            .spawn(move || {
                let mut stdin = std::io::stdin();
                let mut scratch = [0u8; 64];
                while let Ok(n) = stdin.read(&mut scratch) {
                    if n == 0 {
                        break;
                    }
                }
                let _ = stdin_eof_tx.send(());
            })
            .ok();
    }

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = stdin_eof_rx, if parent_stdin_watchdog => {}
    }

    handle.shutdown_graceful().await;
}
