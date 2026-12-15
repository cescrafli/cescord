use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// Manages an external `cescord-server` child process when the user hosts locally.
/// Strictly decoupled: `cescord-client` has zero compile-time dependency on `cescord-server`.
pub struct LocalServerProcess {
    pub tcp_addr: String,
    pub udp_port: u16,
    child: Child,
}

impl Drop for LocalServerProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn find_server_binary() -> PathBuf {
    let bin_name = if cfg!(windows) {
        "cescord-server.exe"
    } else {
        "cescord-server"
    };
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(bin_name);
        if sibling.exists() {
            return sibling;
        }
    }
    PathBuf::from(bin_name)
}

pub fn spawn_local_server(data_dir: &Path, server_name: &str) -> Result<LocalServerProcess, String> {
    let bin = find_server_binary();
    let mut cmd = Command::new(&bin);
    cmd.args([
        "--tcp",
        "127.0.0.1:4242",
        "--fallback-port",
        "--data",
        &data_dir.to_string_lossy(),
        "--name",
        server_name,
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(|e| {
        format!(
            "Gagal menjalankan proses server lokal '{}': {e}. Pastikan cescord-server sudah dibangun di folder yang sama.",
            bin.display()
        )
    })?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Gagal membaca stdout server lokal.".to_string())?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            if let Some(rest) = line.strip_prefix("CESCORD_READY ") {
                let mut tcp = None;
                let mut udp = None;
                for part in rest.split_whitespace() {
                    if let Some(v) = part.strip_prefix("tcp=") {
                        tcp = Some(v.to_string());
                    } else if let Some(v) = part.strip_prefix("udp=") {
                        udp = v.parse::<u16>().ok();
                    }
                }
                if let (Some(t), Some(u)) = (tcp, udp) {
                    let _ = tx.send((t, u));
                    return;
                }
            }
        }
    });

    match rx.recv_timeout(Duration::from_secs(6)) {
        Ok((tcp_addr, udp_port)) => Ok(LocalServerProcess {
            tcp_addr,
            udp_port,
            child,
        }),
        Err(_) => {
            let _ = child.kill();
            Err("Timeout menunggu server lokal siap menerima koneksi.".into())
        }
    }
}
