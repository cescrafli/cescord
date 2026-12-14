use cescord::crypto::hybrid_pqc::format_fingerprint_short;
use cescord::server::{ServerConfig, start_server};
use std::path::PathBuf;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let bind_addr = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:4242".to_string());
    let data_dir = args
        .get(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cescord_data").join("server"));

    let tcp_bind: std::net::SocketAddr = bind_addr
        .parse()
        .expect("Alamat bind TCP harus format IP:PORT");
    let udp_bind = format!("{}:0", tcp_bind.ip()).parse().unwrap();

    let handle = start_server(ServerConfig {
        tcp_bind,
        udp_bind,
        data_dir: data_dir.clone(),
        server_name: "Tongkrongan Lokal CesCord".into(),
    })
    .await
    .expect("Gagal menjalankan cescord-server");

    println!("=== CesCord Server (100% Rust | Hybrid Classical + PQC) ===");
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
