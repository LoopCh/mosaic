//! Engine process lifecycle: spawn without a console window, pump logs,
//! wait until inbounds are listening, kill on stop/drop.

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};

use crate::model::EngineKind;
use crate::util::LogBuf;

pub struct EngineProcess {
    pub kind: EngineKind,
    pub pid: Option<u32>,
    child: Child,
}

impl EngineProcess {
    pub async fn spawn(kind: EngineKind, exe: &Path, config: &Path, logs: Arc<LogBuf>) -> Result<Self, String> {
        let mut cmd = Command::new(exe);
        cmd.arg("run").arg("-c").arg(config);
        if kind == EngineKind::Singbox {
            // Plain log lines (no ANSI colour codes) for the Logs screen.
            cmd.arg("--disable-color");
        }
        cmd
            .current_dir(exe.parent().unwrap_or_else(|| Path::new(".")))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            // CREATE_NO_WINDOW: no console flashing for engine processes.
            cmd.creation_flags(0x0800_0000);
            if crate::sys::is_admin() {
                cmd.env_clear();
                if let Some(root) = crate::sys::system_command("reg").parent().and_then(Path::parent) {
                    cmd.env("SystemRoot", root);
                }
            }
        }
        let mut child = cmd.spawn().map_err(|e| format!("cannot start {}: {e}", exe.display()))?;
        let tag = kind.label().to_string();
        if let Some(out) = child.stdout.take() {
            pump(out, tag.clone(), logs.clone());
        }
        if let Some(err) = child.stderr.take() {
            pump(err, tag.clone(), logs.clone());
        }
        logs.push(format!("[hub] started {tag} (pid {})", child.id().unwrap_or(0)));
        Ok(Self { kind, pid: child.id(), child })
    }

    /// Some(exit status) if the process has already exited.
    pub fn exited(&mut self) -> Option<String> {
        match self.child.try_wait() {
            Ok(Some(st)) => Some(st.to_string()),
            _ => None,
        }
    }

    pub async fn stop(mut self) {
        if self.exited().is_some() {
            return;
        }
        // Let Unix engines shut down gracefully before escalating to SIGKILL.
        #[cfg(unix)]
        if let Some(pid) = self.pid {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
            if tokio::time::timeout(Duration::from_secs(3), self.child.wait()).await.is_ok() {
                return;
            }
        }
        let _ = self.child.kill().await;
    }

    /// Wait until every port accepts connections, or fail early if the process dies.
    pub async fn wait_ports(&mut self, ports: &[u16], timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        for &p in ports {
            loop {
                if let Some(st) = self.exited() {
                    return Err(format!("{} exited right after start ({st})", self.kind.label()));
                }
                if TcpStream::connect(("127.0.0.1", p)).await.is_ok() {
                    break;
                }
                if Instant::now() > deadline {
                    return Err(format!("{} did not open port {p} within {} s", self.kind.label(), timeout.as_secs()));
                }
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
        }
        Ok(())
    }
}

/// Only isolate a node when the engine names an offending outbound. A missing
/// binary, an occupied port or a malformed global config must not evict nodes.
pub async fn rejected_slot(kind: EngineKind, exe: &Path, config: &Path, cfg: &serde_json::Value) -> Option<usize> {
    let mut cmd = Command::new(exe);
    match kind {
        EngineKind::Xray => cmd.args(["run", "-test", "-c"]),
        EngineKind::Singbox => cmd.args(["check", "--disable-color", "-c"]),
    };
    cmd.arg(config).stdin(Stdio::null()).kill_on_drop(true);
    if let Some(dir) = exe.parent() {
        cmd.current_dir(dir);
    }
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    let out = tokio::time::timeout(Duration::from_secs(4), cmd.output()).await.ok()?.ok()?;
    if out.status.success() {
        return None;
    }
    let text = format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    slot_from_error(kind, &text, cfg)
}

fn slot_from_error(kind: EngineKind, text: &str, cfg: &serde_json::Value) -> Option<usize> {
    match kind {
        EngineKind::Xray => text.split_once("failed to build outbound config with tag out-")?.1
            .split_whitespace().next()?.parse().ok(),
        EngineKind::Singbox => {
            let line = text.lines().find(|line| line.starts_with("FATAL["))?;
            for (key, prefix) in [("outbounds", "outbound["), ("endpoints", "endpoint["), ("outbounds", "outbounds["), ("endpoints", "endpoints[")] {
                if let Some((_, rest)) = line.split_once(prefix) {
                    let index: usize = rest.split_once(']')?.0.parse().ok()?;
                    return cfg[key][index]["tag"].as_str()?.strip_prefix("out-")?.parse().ok();
                }
            }
            None
        }
    }
}

#[test]
fn rejected_slot_uses_original_tags() {
    let cfg = serde_json::json!({"endpoints":[{"tag":"out-3"}],"outbounds":[{"tag":"out-1"}]});
    assert_eq!(slot_from_error(EngineKind::Singbox, "FATAL[0000] initialize endpoint[0]: bad key", &cfg), Some(3));
    assert_eq!(slot_from_error(EngineKind::Singbox, "FATAL[0000] outbounds[0].tls: unknown", &cfg), Some(1));
    assert_eq!(slot_from_error(EngineKind::Xray, "infra/conf: failed to build outbound config with tag out-12 > bad", &cfg), Some(12));
    assert_eq!(slot_from_error(EngineKind::Xray, "address already in use", &cfg), None);
}

fn pump<R: AsyncRead + Unpin + Send + 'static>(r: R, tag: String, logs: Arc<LogBuf>) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            logs.push(format!("[{tag}] {l}"));
        }
    });
}

/// Ask the OS for `n` distinct free loopback ports.
pub fn alloc_ports(n: usize) -> Result<Vec<u16>, String> {
    let mut hold = Vec::with_capacity(n);
    let mut ports = Vec::with_capacity(n);
    for _ in 0..n {
        let l = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("no free port: {e}"))?;
        ports.push(l.local_addr().map_err(|e| e.to_string())?.port());
        hold.push(l);
    }
    drop(hold);
    Ok(ports)
}

/// `<engine> version`, first line, for the Engines screen.
pub async fn version(exe: &Path) -> Option<String> {
    let mut cmd = Command::new(exe);
    cmd.arg("version").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000);
    }
    let out = tokio::time::timeout(Duration::from_secs(4), cmd.output()).await.ok()?.ok()?;
    String::from_utf8_lossy(&out.stdout).lines().next().map(|s| s.trim().to_string())
}
