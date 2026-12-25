use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

/// Manages an external `cescord-server` child process when the user hosts locally.
/// Uses both a Win32 Job Object (`KILL_ON_JOB_CLOSE`) and a cross-platform stdin EOF watchdog
/// so crashes or force-kills never leave orphaned child servers.
#[derive(Debug)]
pub struct LocalServerProcess {
    pub tcp_addr: String,
    pub bind_tcp_addr: String,
    pub udp_port: u16,
    pub allow_lan: bool,
    pub expected_fingerprint: Option<[u8; 32]>,
    child: Child,
    _stdin_keepalive: Option<ChildStdin>,
    recent_stderr: Arc<Mutex<VecDeque<String>>>,
    #[cfg(windows)]
    job_handle: isize,
}

impl LocalServerProcess {
    pub fn stderr_tail(&self) -> Vec<String> {
        self.recent_stderr
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }
}

impl Drop for LocalServerProcess {
    fn drop(&mut self) {
        self._stdin_keepalive.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
        #[cfg(windows)]
        if self.job_handle != 0 {
            // SAFETY: `job_handle` was created by `CreateJobObjectW` and owned exclusively by `LocalServerProcess`.
            unsafe {
                let _ = windows_sys::Win32::Foundation::CloseHandle(
                    self.job_handle as windows_sys::Win32::Foundation::HANDLE,
                );
            }
            self.job_handle = 0;
        }
    }
}

#[cfg(windows)]
fn bind_kill_on_close_job(child: &Child) -> isize {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };

    // SAFETY: Win32 Job Object creation + limit assignment before `LocalServerProcess` assumes ownership.
    unsafe {
        let job = CreateJobObjectW(ptr::null(), ptr::null());
        if job.is_null() {
            return 0;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok_set = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok_set == 0 {
            let _ = CloseHandle(job);
            return 0;
        }
        let proc_handle = child.as_raw_handle() as HANDLE;
        if AssignProcessToJobObject(job, proc_handle) == 0 {
            let _ = CloseHandle(job);
            return 0;
        }
        job as isize
    }
}

fn find_server_binary() -> Result<PathBuf, String> {
    let bin_name = "cescord-server.exe";
    if let Ok(exe) = std::env::current_exe() {
        #[cfg(not(debug_assertions))]
        {
            if let Some(dir) = exe.parent() {
                let candidate = dir.join(bin_name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
        #[cfg(debug_assertions)]
        {
            for ancestor in exe.ancestors().skip(1).take(6) {
                if !ancestor
                    .components()
                    .any(|c| c.as_os_str() == std::ffi::OsStr::new("target"))
                {
                    break;
                }
                let candidate = ancestor.join(bin_name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }
    Err(format!(
        "Binary '{bin_name}' not found next to the client executable."
    ))
}

fn parse_hex_fp(hex_str: &str) -> Option<[u8; 32]> {
    if hex_str.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (chunks, rem) = hex_str.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    for (i, chunk) in chunks.iter().enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

pub fn spawn_local_server(
    data_dir: &Path,
    server_name: &str,
    allow_lan: bool,
) -> Result<LocalServerProcess, String> {
    let bin = find_server_binary()?;
    let (tcp_arg, udp_arg) = if allow_lan {
        ("0.0.0.0:4242", "0.0.0.0:4243")
    } else {
        ("127.0.0.1:4242", "127.0.0.1:0")
    };
    let mut cmd = Command::new(&bin);
    cmd.args([
        "--tcp",
        tcp_arg,
        "--udp",
        udp_arg,
        "--fallback-port",
        "--parent-stdin-watchdog",
        "--data",
        &data_dir.to_string_lossy(),
        "--name",
        server_name,
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(|e| {
        format!(
            "Failed to launch local server process '{}': {e}",
            bin.display()
        )
    })?;

    #[cfg(windows)]
    let job_handle = bind_kill_on_close_job(&child);

    let stdin_keepalive = child.stdin.take();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to capture local server stdout.".to_string())?;
    let stderr = child.stderr.take();

    let stderr_ring = Arc::new(Mutex::new(VecDeque::with_capacity(32)));
    if let Some(err_stream) = stderr {
        let ring_clone = Arc::clone(&stderr_ring);
        std::thread::Builder::new()
            .name("cescord-srv-stderr".into())
            .spawn(move || {
                let reader = BufReader::new(err_stream);
                for line in reader.lines().map_while(Result::ok) {
                    if let Ok(mut g) = ring_clone.lock() {
                        if g.len() >= 32 {
                            g.pop_front();
                        }
                        g.push_back(line);
                    }
                }
            })
            .ok();
    }

    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("cescord-srv-stdout".into())
        .spawn(move || {
            let reader = BufReader::new(stdout);
            let mut signaled = false;
            // Drain stdout continuously to EOF so child server never hits BrokenPipe.
            for line in reader.lines().map_while(Result::ok) {
                if !signaled && let Some(rest) = line.strip_prefix("CESCORD_READY ") {
                    let mut tcp = None;
                    let mut udp = None;
                    let mut fp = None;
                    for part in rest.split_whitespace() {
                        if let Some(v) = part.strip_prefix("tcp=") {
                            tcp = Some(v.to_string());
                        } else if let Some(v) = part.strip_prefix("udp=") {
                            udp = v.parse::<u16>().ok();
                        } else if let Some(v) = part.strip_prefix("fp=") {
                            fp = parse_hex_fp(v);
                        }
                    }
                    if let (Some(t), Some(u)) = (tcp, udp) {
                        signaled = true;
                        let _ = tx.send((t, u, fp));
                    }
                }
            }
        })
        .map_err(|e| format!("Failed to spawn stdout reader: {e}"))?;

    match rx.recv_timeout(Duration::from_secs(8)) {
        Ok((bind_tcp_addr, udp_port, expected_fingerprint)) => {
            let tcp_addr = if let Some(port) = bind_tcp_addr.strip_prefix("0.0.0.0:") {
                format!("127.0.0.1:{port}")
            } else {
                bind_tcp_addr.clone()
            };
            Ok(LocalServerProcess {
                tcp_addr,
                bind_tcp_addr,
                udp_port,
                allow_lan,
                expected_fingerprint,
                child,
                _stdin_keepalive: stdin_keepalive,
                recent_stderr: stderr_ring,
                #[cfg(windows)]
                job_handle,
            })
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            let tail = stderr_ring
                .lock()
                .map(|g| g.iter().cloned().collect::<Vec<_>>().join(" | "))
                .unwrap_or_default();
            if tail.is_empty() {
                Err("Timed out waiting for CESCORD_READY from local server.".into())
            } else {
                Err(format!(
                    "Timed out waiting for CESCORD_READY from local server ({tail})."
                ))
            }
        }
    }
}
