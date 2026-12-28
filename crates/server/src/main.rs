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

    let parse_flag_val = |flag: &str, args: &[String], idx: &mut usize| -> String {
        if *idx + 1 >= args.len() {
            let _ = writeln!(std::io::stderr(), "Missing value for flag '{flag}'.");
            std::process::exit(1);
        }
        let v = args[*idx + 1].clone();
        *idx += 2;
        v
    };
    let parse_flag_num = |flag: &str, args: &[String], idx: &mut usize| -> u64 {
        let raw = parse_flag_val(flag, args, idx);
        match raw.parse::<u64>() {
            Ok(n) => n,
            Err(e) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "Invalid numeric value for '{flag}' ('{raw}'): {e}"
                );
                std::process::exit(1);
            }
        }
    };

    let mut pos = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--tcp" => {
                bind_addr = parse_flag_val("--tcp", &args, &mut i);
                has_tcp_flag = true;
            }
            "--udp" => {
                udp_bind_arg = Some(parse_flag_val("--udp", &args, &mut i));
            }
            "--data" => {
                data_dir = PathBuf::from(parse_flag_val("--data", &args, &mut i));
                has_data_flag = true;
            }
            "--name" => {
                server_name = parse_flag_val("--name", &args, &mut i);
            }
            "--max-connections" => {
                limits.max_connections =
                    (parse_flag_num("--max-connections", &args, &mut i) as usize).max(1);
            }
            "--max-connections-per-ip" => {
                limits.max_connections_per_ip =
                    (parse_flag_num("--max-connections-per-ip", &args, &mut i) as usize).max(1);
            }
            "--max-argon2" => {
                limits.max_argon2_concurrent =
                    (parse_flag_num("--max-argon2", &args, &mut i) as usize).max(1);
            }
            "--max-rate-limit-ips" => {
                limits.max_rate_limit_ips =
                    (parse_flag_num("--max-rate-limit-ips", &args, &mut i) as usize).max(64);
            }
            "--udp-timeout-secs" => {
                limits.udp_stale_timeout_secs =
                    parse_flag_num("--udp-timeout-secs", &args, &mut i).max(5);
            }
            "--orphan-ttl-ms" => {
                limits.orphan_blob_ttl_ms =
                    parse_flag_num("--orphan-ttl-ms", &args, &mut i).max(10_000);
            }
            "--max-blob-disk-mb" => {
                limits.max_total_blob_disk_bytes =
                    parse_flag_num("--max-blob-disk-mb", &args, &mut i)
                        .max(8)
                        .saturating_mul(1024 * 1024);
            }
            "--max-orphan-user-mb" => {
                limits.max_orphan_blob_bytes_per_user =
                    parse_flag_num("--max-orphan-user-mb", &args, &mut i)
                        .max(4)
                        .saturating_mul(1024 * 1024);
            }
            "--invite-code" => {
                initial_invite_code = Some(parse_flag_val("--invite-code", &args, &mut i));
            }
            "--max-upload-ram-mb" => {
                limits.max_global_upload_inflight_bytes =
                    (parse_flag_num("--max-upload-ram-mb", &args, &mut i) as usize)
                        .max(8)
                        .saturating_mul(1024 * 1024);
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
            other if other.starts_with('-') => {
                let _ = writeln!(std::io::stderr(), "Unknown command-line flag: '{other}'.");
                std::process::exit(1);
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
        Err(err)
            if fallback_port
                && (err.contains("Failed to bind TCP") || err.contains("Failed to bind UDP"))
                && (err.contains("10048")
                    || err.contains("Address already in use")
                    || err.contains("AddrInUse")
                    || err.to_ascii_lowercase().contains("in use")) =>
        {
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
        "=== CesCord Server (Memory-Safe Rust | True E2EE v9 Hybrid PQC) ==="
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
