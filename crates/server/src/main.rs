use cescord_crypto::identity::{format_fingerprint_hex, format_fingerprint_short};
use cescord_server::{ServerConfig, start_server};
use std::io::Write;
use std::path::PathBuf;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut bind_addr = "127.0.0.1:4242".to_string();
    let mut data_dir = PathBuf::from("cescord_data").join("server");
    let mut server_name = "Tongkrongan Lokal CesCord".to_string();
    let mut fallback_port = false;

    let mut pos = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--tcp" if i + 1 < args.len() => {
                bind_addr = args[i + 1].clone();
                i += 2;
            }
            "--data" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--name" if i + 1 < args.len() => {
                server_name = args[i + 1].clone();
                i += 2;
            }
            "--fallback-port" => {
                fallback_port = true;
                i += 1;
            }
            other => {
                pos.push(other.to_string());
                i += 1;
            }
        }
    }
    if let Some(a) = pos.first() {
        bind_addr = a.clone();
    }
    if let Some(d) = pos.get(1) {
        data_dir = PathBuf::from(d);
    }

    let tcp_bind: std::net::SocketAddr = bind_addr
        .parse()
        .expect("Alamat bind TCP harus format IP:PORT");
    let udp_bind: std::net::SocketAddr = format!("{}:0", tcp_bind.ip()).parse().unwrap();

    let handle = match start_server(ServerConfig {
        tcp_bind,
        udp_bind,
        data_dir: data_dir.clone(),
        server_name: server_name.clone(),
    })
    .await
    {
        Ok(h) => h,
        Err(err) if fallback_port => {
            let fallback_bind: std::net::SocketAddr =
                format!("{}:0", tcp_bind.ip()).parse().unwrap();
            start_server(ServerConfig {
                tcp_bind: fallback_bind,
                udp_bind,
                data_dir: data_dir.clone(),
                server_name,
            })
            .await
            .unwrap_or_else(|e| panic!("Gagal menjalankan cescord-server: {err} / {e}"))
        }
        Err(err) => panic!("Gagal menjalankan cescord-server: {err}"),
    };

    println!(
        "CESCORD_READY tcp={} udp={} fp={}",
        handle.tcp_addr,
        handle.udp_port,
        format_fingerprint_hex(&handle.fingerprint)
    );
    let _ = std::io::stdout().flush();

    println!("=== CesCord Server (100% Rust | True E2EE Hybrid PQC) ===");
    println!("TCP Control : {}", handle.tcp_addr);
    println!("UDP Voice   : {}", handle.udp_port);
    println!("Data Folder : {}", data_dir.display());
    println!(
        "Fingerprint : {} (Ed25519 + NIST ML-DSA-65)",
        format_fingerprint_short(&handle.fingerprint)
    );
    println!("Tekan Ctrl+C untuk mematikan server.");

    let _ = tokio::signal::ctrl_c().await;
    drop(handle);
}
