// SPDX-License-Identifier: GPL-2.0-only
//! System utilities: sysroot path resolution, bounded-timeout command execution,
//! and testable `CmdRunner` / `NpuCtl` / `Clock` abstractions.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use zte_sys::libc_ffi::{ioctl_ptr, OwnedFd, ENOTTY, O_CLOEXEC, O_RDWR};
use zte_sys::uapi_npu::{
    zte_npu_tun_op_req, ZteNpuTunV2Req, ZTE_NPU_CTL_DEV_PATH, ZTE_NPU_CTL_IOC_TUN_CFG_V2,
    ZTE_NPU_CTL_IOC_TUN_OP, ZTE_NPU_CTL_VERSION, ZTE_NPU_TUN_OP_SET_CMD, ZTE_NPU_TUN_V2_OP_DISABLE,
};

pub const NPU_TUN_OWNER_FILE: &str = "/var/run/ferro/npu_tun.owner";
pub const TPROXY_OWNER_FILE: &str = "/var/run/ferro-tproxy-owner";

/// Return `true` when `root` targets the live host root filesystem (`"/"` or empty).
pub fn is_live_root(root: &Path) -> bool {
    root.as_os_str().is_empty() || root == Path::new("/")
}

/// Resolve an absolute path (`"/etc/ipsec-gw/..."`) inside `root`.
pub fn resolve_root(root: &Path, abs_path: &str) -> PathBuf {
    if is_live_root(root) {
        PathBuf::from(abs_path)
    } else {
        root.join(abs_path.trim_start_matches('/'))
    }
}

/// Captured subprocess execution result.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CmdOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Abstraction over external CLI invocations (`ip`, `nft`, `swanctl`, init scripts, fetchers).
pub trait CmdRunner: Send + Sync {
    fn run(&self, bin: &str, args: &[&str], timeout_ms: u64) -> Result<CmdOutput, String>;

    fn run_with_stdin(
        &self,
        bin: &str,
        args: &[&str],
        stdin_data: &str,
        timeout_ms: u64,
    ) -> Result<CmdOutput, String> {
        let _ = stdin_data;
        self.run(bin, args, timeout_ms)
    }
}

/// Abstraction over `/dev/zx279133-ctl` NPU TUN disarm ioctl.
pub trait NpuCtl: Send + Sync {
    fn disarm_tun(&self, root: &Path) -> Result<(), String>;
}

/// Monotonic millisecond clock abstraction for deterministic daemon/debounce testing.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Real monotonic clock backed by `zte_sys::libc_ffi::monotonic_ms`.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        zte_sys::libc_ffi::monotonic_ms()
    }
}

/// Real subprocess runner with `LD_PRELOAD` stripped, `Stdio::null()` stdin (unless provided),
/// concurrent pipe draining (prevents pipe-buffer deadlock), and strict wall-clock timeouts.
pub struct RealCmdRunner;

impl RealCmdRunner {
    fn exec_inner(
        bin: &str,
        args: &[&str],
        stdin_data: Option<&str>,
        timeout_ms: u64,
    ) -> Result<CmdOutput, String> {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .env_remove("LD_PRELOAD")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed executing {bin}: {e}"))?;

        if let Some(data) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(data.as_bytes());
            }
        }

        let out_pipe = child.stdout.take();
        let err_pipe = child.stderr.take();
        let out_reader = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = out_pipe {
                let _ = std::io::Read::read_to_end(&mut r, &mut buf);
            }
            buf
        });
        let err_reader = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = err_pipe {
                let _ = std::io::Read::read_to_end(&mut r, &mut buf);
            }
            buf
        });

        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(50));
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = out_reader.join();
                        let _ = err_reader.join();
                        return Err(format!("{bin} timed out after {timeout_ms}ms"));
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_reader.join();
                    let _ = err_reader.join();
                    return Err(format!("wait failed for {bin}: {e}"));
                }
            }
        };

        let stdout_bytes = out_reader.join().unwrap_or_default();
        let stderr_bytes = err_reader.join().unwrap_or_default();
        Ok(CmdOutput {
            code: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        })
    }
}

impl CmdRunner for RealCmdRunner {
    fn run(&self, bin: &str, args: &[&str], timeout_ms: u64) -> Result<CmdOutput, String> {
        Self::exec_inner(bin, args, None, timeout_ms)
    }

    fn run_with_stdin(
        &self,
        bin: &str,
        args: &[&str],
        stdin_data: &str,
        timeout_ms: u64,
    ) -> Result<CmdOutput, String> {
        Self::exec_inner(bin, args, Some(stdin_data), timeout_ms)
    }
}

/// Offline sysroot runner used when public `cmd_*` APIs are called against a test tempdir
/// (`root != "/"`), reading optional mock fixtures under `<root>/tmp/` and never spawning host CLIs.
pub struct OfflineSysrootRunner {
    root: PathBuf,
}

impl OfflineSysrootRunner {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }
}

impl CmdRunner for OfflineSysrootRunner {
    fn run(&self, bin: &str, args: &[&str], _timeout_ms: u64) -> Result<CmdOutput, String> {
        if bin == "swanctl" && args.first() == Some(&"--list-sas") {
            let stdout =
                fs::read_to_string(self.root.join("tmp/ipsec-gw-sas.txt")).unwrap_or_default();
            return Ok(CmdOutput {
                code: 0,
                stdout,
                stderr: String::new(),
            });
        }
        if bin == "nft" {
            if args == ["list", "table", "inet", "ferro_tproxy"] {
                let exists = fs::read_to_string(self.root.join("tmp/ipsec-gw-tproxy-nft.txt"))
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                return Ok(CmdOutput {
                    code: if exists { 0 } else { 1 },
                    stdout: String::new(),
                    stderr: String::new(),
                });
            }
            if args.contains(&"ipsec_gw") && args.contains(&"list") {
                let stdout =
                    fs::read_to_string(self.root.join("tmp/ipsec-gw-nft.txt")).unwrap_or_default();
                return Ok(CmdOutput {
                    code: 0,
                    stdout,
                    stderr: String::new(),
                });
            }
            if let Some(pos) = args.iter().position(|a| *a == "-f") {
                if let Some(file) = args.get(pos + 1) {
                    let content = fs::read_to_string(file)
                        .map_err(|e| format!("offline nft missing file {file}: {e}"))?;
                    if content.trim().is_empty() {
                        return Ok(CmdOutput {
                            code: 1,
                            stdout: String::new(),
                            stderr: "empty nft file".to_string(),
                        });
                    }
                    if !args.contains(&"-c") {
                        let dst = self.root.join("tmp/ipsec-gw-last-applied.nft");
                        if let Some(p) = dst.parent() {
                            let _ = fs::create_dir_all(p);
                        }
                        let _ = fs::write(dst, content);
                    }
                }
            }
            return Ok(CmdOutput::default());
        }
        if bin == "ip" && args == ["-o", "addr", "show", "dev", "xfrm0"] {
            let stdout =
                fs::read_to_string(self.root.join("tmp/ipsec-gw-xfrm0.txt")).unwrap_or_default();
            return Ok(CmdOutput {
                code: 0,
                stdout,
                stderr: String::new(),
            });
        }
        Ok(CmdOutput::default())
    }
}

/// Real ZX279133 NPU TUN ioctl controller (`0x0e` ZFP4 with `ENOTTY`-only `0x0a` fallback).
pub struct RealNpuCtl;

impl NpuCtl for RealNpuCtl {
    fn disarm_tun(&self, root: &Path) -> Result<(), String> {
        let dev_path = resolve_root(root, ZTE_NPU_CTL_DEV_PATH);
        let owner_path = resolve_root(root, NPU_TUN_OWNER_FILE);
        if !dev_path.exists() {
            let _ = fs::remove_file(&owner_path);
            return Ok(());
        }
        let dev_s = dev_path.to_string_lossy();
        let fd = OwnedFd::open(&dev_s, O_RDWR | O_CLOEXEC, 0)
            .map_err(|e| format!("failed opening {dev_s}: {e}"))?;

        let mut req_v2 = ZteNpuTunV2Req {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_TUN_V2_OP_DISABLE,
            ..Default::default()
        };

        let mut v2_err = None;
        for attempt in 0..3 {
            match ioctl_ptr(fd.raw(), ZTE_NPU_CTL_IOC_TUN_CFG_V2, &mut req_v2) {
                Ok(_) => {
                    let _ = fs::remove_file(&owner_path);
                    return Ok(());
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted && attempt < 2 => continue,
                Err(e) => {
                    v2_err = Some(e);
                    break;
                }
            }
        }

        let err = v2_err.unwrap();
        if err.raw_os_error() == Some(ENOTTY) {
            let mut req_v1 = Box::new(zte_npu_tun_op_req::default());
            req_v1.version = ZTE_NPU_CTL_VERSION;
            req_v1.op = ZTE_NPU_TUN_OP_SET_CMD;
            let cmd = b"off";
            req_v1.cmd_len = cmd.len() as u32;
            req_v1.cmd[..cmd.len()].copy_from_slice(cmd);
            let res = ioctl_ptr(fd.raw(), ZTE_NPU_CTL_IOC_TUN_OP, &mut *req_v1);
            req_v1.cmd.fill(0);
            req_v1.cmd_len = 0;
            res.map_err(|le| format!("legacy 0x0a NPU TUN disable failed: {le}"))?;
            let _ = fs::remove_file(&owner_path);
            return Ok(());
        }

        Err(format!("ZFP4 NPU TUN v2 disable ioctl failed: {err}"))
    }
}

/// Offline sysroot NPU controller that clears `npu_tun.owner` without touching `/dev`.
pub struct NoopNpuCtl;

impl NpuCtl for NoopNpuCtl {
    fn disarm_tun(&self, root: &Path) -> Result<(), String> {
        let _ = fs::remove_file(resolve_root(root, NPU_TUN_OWNER_FILE));
        Ok(())
    }
}
