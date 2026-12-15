use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// Manages an external `cescord-server` child process when the user hosts locally.
/// Uses a Windows Job Object with `KILL_ON_JOB_CLOSE` so crashes or force-kills never orphan child servers.
pub struct LocalServerProcess {
    pub tcp_addr: String,
    pub udp_port: u16,
    child: Child,
    #[cfg(windows)]
    job_handle: isize,
}

impl Drop for LocalServerProcess {
    fn drop(&mut self) {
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

pub fn spawn_local_server(
    data_dir: &Path,
    server_name: &str,
) -> Result<LocalServerProcess, String> {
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

    #[cfg(windows)]
    let job_handle = bind_kill_on_close_job(&child);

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
            #[cfg(windows)]
            job_handle,
        }),
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            #[cfg(windows)]
            if job_handle != 0 {
                unsafe {
                    let _ = windows_sys::Win32::Foundation::CloseHandle(
                        job_handle as windows_sys::Win32::Foundation::HANDLE,
                    );
                }
            }
            Err("Timeout menunggu server lokal siap menerima koneksi.".into())
        }
    }
}
