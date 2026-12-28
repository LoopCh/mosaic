//! The controller owns state, the running session (hub + engines + TUN) and
//! is the only API the UI and CLI talk to.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use crate::engines::{self, Slot};
use crate::geo::{self, GeoData};
use crate::hub::{self, Hub, Routing, Upstream};
use crate::links;
use crate::model::*;
use crate::process::{self, EngineProcess};
use crate::resolver::{self, DnsCache, Resolver};
use crate::rules;
use crate::stats::{ConnView, Stats};
use crate::store;
use crate::sys;
use crate::updates::{self, AppUpdate, EngineUpdate};
use crate::util::{now_ms, LogBuf};

// ---------------------------------------------------------------- views for the UI

#[derive(Clone, Debug, Serialize)]
pub struct Latency {
    /// Connection time: first response byte on a new connection (handshakes included).
    pub ms: Option<u32>,
    /// One round trip through the tunnel on an open connection (like "ping" in speed tests).
    pub rtt: Option<u32>,
    pub error: Option<String>,
    pub at_ms: u64,
}

/// What a connect / reconnect is doing right now (polled by the UI without waiting
/// for the controller lock, which connect holds).
#[derive(Clone, Debug, Default, Serialize)]
pub struct Progress {
    /// prepare | engines | check | route | dns — None when idle.
    pub step: Option<&'static str>,
    pub detail: Option<String>,
    pub since_ms: u64,
}

/// Does traffic actually go through the active node?
#[derive(Clone, Debug, Default, Serialize)]
pub struct Health {
    /// "ok", "degraded" (the node stopped answering) or "unknown".
    pub state: &'static str,
    pub error: Option<String>,
    pub checked_ms: u64,
    pub ms: Option<u32>,
}

/// A node the routing uses: the active one, and every node a rule (or "everything else")
/// sends traffic to. Shown on Home, with its state while connected.
#[derive(Debug, Clone, Serialize)]
pub struct RouteView {
    pub id: String,
    pub name: String,
    /// The active node: rules "→ active node" follow it.
    pub main: bool,
    /// What the rules send there ("youtube.com", "geosite:netflix", "app telegram.exe" …).
    pub rules: Vec<String>,
    /// "Everything else" (the final rule) goes there.
    pub everything_else: bool,
    /// "ok", "down" or "unknown" (not connected / not checked yet).
    pub state: &'static str,
    pub ms: Option<u32>,
    pub error: Option<String>,
}

/// Health of a node used by rules (the active node has `Health`).
#[derive(Debug, Clone, Default)]
struct RouteHealth {
    state: &'static str,
    ms: Option<u32>,
    error: Option<String>,
    /// Failed checks in a row; "down" from two.
    fails: u32,
}

/// What a rule looks like in one word.
fn rule_label(r: &Rule) -> String {
    match r.kind {
        RuleKind::Domain | RuleKind::DomainSuffix | RuleKind::IpCidr => r.value.clone(),
        RuleKind::DomainKeyword => format!("*{}*", r.value),
        RuleKind::Port => format!("port {}", r.value),
        RuleKind::Geoip => format!("geoip:{}", r.value),
        RuleKind::Geosite => format!("geosite:{}", r.value),
        RuleKind::ProcessName => format!("app {}", r.value),
    }
}

/// "2 rule(s) (netflix.com, geosite:netflix)", "everything else" — for the log.
fn route_what(rules: &[String], everything_else: bool) -> String {
    let mut shown: Vec<String> = rules.iter().take(3).cloned().collect();
    if rules.len() > 3 {
        shown.push(format!("+{}", rules.len() - 3));
    }
    let mut text = if rules.is_empty() { String::new() } else { format!("{} rule(s) ({})", rules.len(), shown.join(", ")) };
    if everything_else {
        text = if text.is_empty() { "everything else".into() } else { format!("{text} and everything else") };
    }
    text
}

/// The nodes the routing uses, the active one first: (id, rules, everything else).
fn used_nodes(st: &State) -> Vec<(String, Vec<String>, bool)> {
    let mut out: Vec<(String, Vec<String>, bool)> = Vec::new();
    let main = st.selected.clone().filter(|id| st.nodes.iter().any(|n| &n.id == id));
    if let Some(id) = &main {
        out.push((id.clone(), Vec::new(), false));
    }
    let slot = |target: &str, out: &mut Vec<(String, Vec<String>, bool)>| -> Option<usize> {
        let id = match target {
            "proxy" => main.clone()?,
            t => t.strip_prefix("node:")?.to_string(),
        };
        Some(match out.iter().position(|(x, _, _)| *x == id) {
            Some(i) => i,
            None => {
                out.push((id, Vec::new(), false));
                out.len() - 1
            }
        })
    };
    for r in st.rules.iter().filter(|r| r.enabled) {
        if let Some(i) = slot(&r.target, &mut out) {
            out[i].1.push(rule_label(r));
        }
    }
    if let Some(i) = slot(&st.settings.final_target, &mut out) {
        out[i].2 = true;
    }
    out
}

#[derive(Debug, Serialize)]
pub struct NodeView {
    #[serde(flatten)]
    pub node: Node,
    pub summary: String,
    pub supported: Vec<EngineKind>,
    pub effective: Option<EngineKind>,
    pub effective_error: Option<String>,
    pub latency: Option<Latency>,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub connected: bool,
    pub mode: Option<Mode>,
    pub since_ms: Option<u64>,
    pub up: u64,
    pub down: u64,
    pub active_conns: usize,
    pub listen_port: Option<u16>,
    /// The local proxy accepts connections from the LAN.
    pub lan: bool,
    pub system_proxy: bool,
    pub tun: bool,
    /// DNS leak protection (WFP filters) is active.
    pub dns_protected: bool,
    pub health: Health,
    /// The active node and the nodes rules send traffic to, with their state.
    pub routes: Vec<RouteView>,
    /// "off", "armed" (connected, protected) or "blocking" (not connected — traffic is blocked
    /// until Mosaic connects again or the user lifts the block).
    pub kill_switch: &'static str,
}

#[derive(Debug, Serialize)]
pub struct EngineInfo {
    pub kind: EngineKind,
    pub name: &'static str,
    pub path: Option<String>,
    pub running: bool,
    pub pids: Vec<u32>,
    pub nodes: usize,
}

#[derive(Debug, Serialize)]
pub struct EngineVersion {
    pub kind: EngineKind,
    pub version: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Snapshot {
    #[serde(skip)]
    pub revision: u64,
    /// Mosaic version (kept in sync across all crates and tauri.conf.json).
    pub version: &'static str,
    pub nodes: Vec<NodeView>,
    pub subscriptions: Vec<Subscription>,
    pub rules: Vec<Rule>,
    pub settings: Settings,
    pub selected: Option<String>,
    pub status: Status,
    pub engines: Vec<EngineInfo>,
    pub is_admin: bool,
    pub data_dir: String,
    pub native_tun_available: bool,
    /// A newer Mosaic release, if found.
    pub app_update: Option<AppUpdate>,
    /// This computer's address in the local network (for "allow LAN").
    pub lan_ip: Option<String>,
    pub geoip_file: Option<String>,
    pub geosite_file: Option<String>,
    /// "windows", "android", "linux", "macos" — the UI hides what does not apply.
    pub platform: &'static str,
    /// Engines can be updated from the app on this platform.
    pub engine_updates: bool,
    /// Updated engines are installed (so "restore bundled versions" makes sense).
    pub engines_updated: bool,
}

#[derive(Debug, Serialize, Default)]
pub struct ImportSummary {
    pub added: usize,
    pub updated: usize,
    pub errors: Vec<String>,
}

// ---------------------------------------------------------------- internals

struct Session {
    hub: Hub,
    engines: Vec<EngineProcess>,
    dns_verified: bool,
    #[cfg(feature = "native-tun")]
    native: Option<crate::tun_native::NativeTun>,
    upstreams: HashMap<String, Upstream>,
    mode: Mode,
    lan: bool,
    system_proxy: bool,
    started_ms: u64,
    /// Pinned node addresses, used by the Linux native TUN helper.
    #[cfg(feature = "native-tun")]
    server_ips: Vec<std::net::IpAddr>,
    geo: Arc<GeoData>,
    resolver: Arc<Resolver>,
    remote_cache: Arc<DnsCache>,
    logs: Arc<LogBuf>,
    #[cfg(windows)]
    dns_guard: Option<crate::wfp::DnsGuard>,
}

impl Session {
    fn tun_failure(&self) -> Option<String> {
        #[cfg(feature = "native-tun")]
        if self.native.as_ref().is_some_and(|t| !t.is_running()) {
            return Some("Native TUN stopped".into());
        }
        None
    }

    fn tun_up(&self) -> bool {
        #[cfg(feature = "native-tun")]
        return self.native.is_some();
        #[cfg(not(feature = "native-tun"))]
        false
    }
}

struct Inner {
    state: State,
    session: Option<Session>,
    latency: HashMap<String, Latency>,
    subscription_requests: HashMap<String, Arc<()>>,
}

#[derive(serde::Deserialize)]
pub struct RoutePreviewRequest {
    pub host: String,
    pub port: u16,
    pub application: Option<String>,
    pub rules: Vec<Rule>,
    pub final_target: String,
}

pub struct DesktopStatus {
    pub revision: u64,
    pub since: Option<u64>,
    pub kill: &'static str,
    pub degraded: bool,
    pub latency: Option<u32>,
    pub partial: bool,
}

pub struct Controller {
    revision: std::sync::atomic::AtomicU64,
    inner: Mutex<Inner>,
    engine_update: Mutex<()>,
    pub stats: Arc<Stats>,
    pub logs: Arc<LogBuf>,
    /// Mirrors `settings.close_to_tray` for the window event handler.
    pub close_to_tray: AtomicBool,
    manual_only: bool,
    /// Ask the background loop for an immediate Smart Connect test.
    smart_kick: AtomicBool,
    /// Ask the background loop to check the active node at the next tick.
    check_kick: AtomicBool,
    app_update: std::sync::Mutex<Option<AppUpdate>>,
    /// Android: the VPN interface handed over by VpnService for the next TUN connect.
    tun_fd: std::sync::Mutex<Option<i32>>,
    cancel_dns: tokio::sync::Notify,
    site_check: Mutex<()>,
    cancel_site_check: tokio::sync::Notify,
    progress: std::sync::Mutex<Progress>,
    health: std::sync::Mutex<Health>,
    /// Nodes used by rules (not the active one): their health while connected.
    route_health: std::sync::Mutex<HashMap<String, RouteHealth>>,

    /// The kill switch is in force (filters / held interface). Mirrored in `killswitch.armed`
    /// in the data folder, so a restart after a crash knows traffic is blocked.
    kill_armed: AtomicBool,
    dir: PathBuf,
    admin: bool,
}

/// Clears the connect progress when connect returns, however it returns.
struct ProgressDone<'a>(&'a Controller);

impl Drop for ProgressDone<'_> {
    fn drop(&mut self) {
        *self.0.progress.lock().unwrap() = Progress::default();
    }
}

/// Marker file: the kill switch is in force (survives a crash / restart).
const KILL_FLAG: &str = "killswitch.armed";

/// Where the kill switch works: TUN on Windows (WFP filters, both stacks) and on Linux with
/// Mosaic's own stack (the held interface). Android has it built in (system VPN settings).
fn kill_switch_supported(settings: &Settings) -> bool {
    settings.mode == Mode::Tun && cfg!(any(windows, target_os = "linux"))
}

/// Linux, at start: what the kill switch left behind (if anything) and whether it still blocks.
/// A leftover interface without the kill switch (Mosaic was killed) only swallows traffic,
/// so it is removed right away.
#[cfg(target_os = "linux")]
fn kill_switch_startup_report(armed: bool) -> Vec<String> {
    let c = crate::linux_tun::route_check();
    let mut out = Vec::new();
    match (armed, c.iface) {
        (true, true) => {
            out.push("[killswitch] the last session did not end normally (Mosaic was closed or killed while connected): \
                      default-route traffic stays blocked until you connect or press “Unblock”"
                .to_string());
            out.push(format!("[killswitch] state: {}", c.summary()));
            if !crate::linux_tun::guard_routes().is_complete() {
                out.push("[killswitch] WARNING: the blocking routes are not complete — traffic is NOT fully blocked".into());
                out.extend(crate::linux_tun::ip_snapshot().into_iter().map(|l| format!("[killswitch] {l}")));
            }
        }
        (true, false) => out.push(
            "[killswitch] Mosaic's interface is gone. Fallback routes remain; press “Unblock” to remove them".into(),
        ),
        (false, true) => {
            out.push(format!("[tun] an interface 'Mosaic' is left from a session that was killed ({}) — removing it", c.summary()));
            let res = crate::linux_tun::helper_binary().and_then(|exe| {
                let o = std::process::Command::new(&exe).arg(crate::linux_tun::CLEAN_ARG).output().map_err(|e| e.to_string())?;
                if o.status.success() {
                    Ok(())
                } else {
                    Err(String::from_utf8_lossy(&o.stdout).trim().trim_start_matches("error: ").to_string())
                }
            });
            match res {
                Ok(()) => out.push("[tun] leftover interface removed".into()),
                Err(e) => out.push(format!("[tun] could not remove the leftover interface: {e}")),
            }
        }
        (false, false) => {}
    }
    out
}

#[cfg(any(windows, target_os = "linux"))]
async fn check_public_routes() -> Result<(), String> {
    // Sample each half independently. Route lookup includes policy routing and existing VPNs.
    for address in ["93.184.215.14", "203.0.113.253", "2001:db8::99", "9000::1"] {
        #[cfg(target_os = "linux")]
        let mut command = {
            let ip = ["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"].into_iter()
                .find(|p| std::path::Path::new(p).is_file()).ok_or("iproute2 is required to verify TUN routes")?;
            let mut command = tokio::process::Command::new(ip);
            command.args(["route", "get", address]);
            command
        };
        #[cfg(windows)]
        let mut command = {
            let mut command = tokio::process::Command::from(sys::powershell());
            let query = format!("Find-NetRoute -RemoteIPAddress '{address}' -ErrorAction Stop | Where-Object DestinationPrefix | Select-Object -First 1 -ExpandProperty InterfaceAlias");
            command.args(["-NoProfile", "-NonInteractive", "-Command", &query]);
            command
        };
        let output = tokio::time::timeout(Duration::from_secs(6), command.kill_on_drop(true).output())
            .await.map_err(|_| format!("Timed out checking the route to {address}"))?
            .map_err(|e| format!("Cannot check the route to {address}: {e}"))?;
        let result = String::from_utf8_lossy(&output.stdout);
        #[cfg(target_os = "linux")]
        let captured = result.split_whitespace().skip_while(|field| *field != "dev").nth(1) == Some("Mosaic");
        #[cfg(windows)]
        let captured = result.trim().eq_ignore_ascii_case("Mosaic");
        if !output.status.success() || !captured {
            return Err(format!("TUN does not capture the route to {address}"));
        }
    }
    Ok(())
}

/// The latency test / health check can open http:// and https:// URLs.
fn probe_url_ok(u: &str) -> bool {
    u.starts_with("http://") || u.starts_with("https://")
}

fn normalize_test_url(url: &str) -> Result<&str, &'static str> {
    let url = url.trim();
    if url.is_empty() {
        return Ok(DEFAULT_TEST_URL);
    }
    if !probe_url_ok(url) {
        return Err("The latency test URL must start with http:// or https://. Leave it empty to use the default.");
    }
    Ok(url)
}

fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

fn routing_for(st: &State, s: &Session) -> Routing {
    Routing {
        rules: st.rules.clone(),
        final_target: st.settings.final_target.clone(),
        selected: st.selected.clone(),
        upstreams: s.upstreams.clone(),
        geo: s.geo.clone(),
        strategy: st.settings.domain_strategy,
        resolver: s.resolver.clone(),
        remote_dns: resolver::parse_dns_server(&st.settings.remote_dns, "1.1.1.1:53"),
        ip_rule_dns: st.settings.ip_rule_dns,
        remote_cache: s.remote_cache.clone(),
        webrtc_guard: st.settings.webrtc_protection && s.mode == Mode::Tun,
        block_quic: st.settings.block_quic && s.mode == Mode::Tun,
        logs: Some(s.logs.clone()),
    }
}

#[cfg(feature = "native-tun")]
fn server_domains(nodes: &[Node]) -> Vec<String> {
    let mut v: Vec<String> = nodes
        .iter()
        .filter(|n| n.server.parse::<std::net::IpAddr>().is_err())
        .map(|n| n.server.to_ascii_lowercase())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Address of the interface used for the default route (no packets are sent).
/// Windows: a Name Resolution Policy (NRPT) rule sending *all* names (".") to some DNS
/// server overrides the DNS of every interface, the TUN's included. Tailscale ("Use Tailscale
/// DNS settings", 100.100.100.100) and corporate VPNs set such rules. Mosaic must not override
/// or allow it (that server forwards outside the tunnel), so it explains instead.
#[cfg(windows)]
fn nrpt_override() -> Option<String> {
    use std::os::windows::process::CommandExt;
    let out = crate::sys::powershell()
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-DnsClientNrptPolicy | ForEach-Object { \"$($_.Namespace)|$($_.NameServers -join ',')\" }",
        ])
        .creation_flags(0x0800_0000)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    nrpt_hint(&text)
}

/// Lines "namespace|server,server" → explanation if all names are redirected.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn nrpt_hint(text: &str) -> Option<String> {
    for line in text.lines() {
        let Some((ns, servers)) = line.trim().split_once('|') else { continue };
        if ns.trim() != "." || servers.trim().is_empty() {
            continue;
        }
        let servers = servers.trim();
        let who = if servers.contains("100.100.100.100") {
            "Tailscale (“Use Tailscale DNS settings”). Turn it off while using Mosaic TUN: Tailscale menu → \
             Preferences → uncheck “Use Tailscale DNS settings”, or run `tailscale set --accept-dns=false`."
                .to_string()
        } else {
            "another VPN or a corporate policy. Turn off its DNS setting or disconnect it while using Mosaic TUN.".to_string()
        };
        return Some(format!(
            "Windows sends all DNS queries to {servers} by a name resolution policy (NRPT) rule, bypassing \
             Mosaic's tunnel — that DNS would leak. The rule comes from {who}"
        ));
    }
    None
}

/// `n` with its server replaced by `ip`; the name stays in SNI / Host where it was implied.
fn pin_node(mut n: Node, ip: String) -> Node {
    let name = std::mem::replace(&mut n.server, ip);
    match &mut n.security {
        Security::Tls { sni, .. } | Security::Reality { sni, .. } if sni.is_empty() => *sni = name.clone(),
        _ => {}
    }
    match &mut n.transport {
        Transport::Ws { host, .. } | Transport::Httpupgrade { host, .. } | Transport::Xhttp { host, .. } if host.is_empty() => {
            *host = name.clone()
        }
        _ => {}
    }
    n
}

fn lan_ip() -> Option<String> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.to_string().starts_with("172.19.0.")).then(|| ip.to_string())
}

fn fix_selection(st: &mut State) {
    let ok = st.selected.as_ref().map_or(false, |sel| st.nodes.iter().any(|n| &n.id == sel));
    if !ok {
        st.selected = st.nodes.first().map(|n| n.id.clone());
    }
}

// Preserve existing IDs used by rules. Only a second owner needs a distinct ID.
fn source_id(st: &State, n: &Node, source: Option<&str>) -> String {
    let alternate = crate::util::node_id(&format!("{}|{}", n.id, source.unwrap_or_default()));
    if st.nodes.iter().any(|e| (e.id == n.id && e.source.as_deref() != source)
        || (e.id == alternate && e.source.as_deref() == source)) {
        alternate
    } else {
        n.id.clone()
    }
}

fn merge_nodes(st: &mut State, nodes: Vec<Node>, source: Option<&str>) -> (usize, usize) {
    let (mut added, mut updated) = (0, 0);
    for mut n in nodes {
        n.id = source_id(st, &n, source);
        n.source = source.map(|s| s.to_string());
        if let Some(existing) = st.nodes.iter_mut().find(|e| e.id == n.id) {
            n.engine = existing.engine;
            *existing = n;
            updated += 1;
        } else {
            st.nodes.push(n);
            added += 1;
        }
    }
    fix_selection(st);
    (added, updated)
}

fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    rest.split(['/', '?', '#']).next().unwrap_or(rest).rsplit('@').next().unwrap_or("").to_string()
}

/// A downloaded subscription: body plus what the provider says about it.
struct Fetched {
    body: String,
    userinfo: Option<String>,
    title: Option<String>,
}

async fn fetch(url: String, ua: String) -> Result<Fetched, String> {
    tokio::task::spawn_blocking(move || {
        let ua = if ua.trim().is_empty() { DEFAULT_SUBSCRIPTION_USER_AGENT } else { &ua };
        let resp = ureq::get(&url)
            .set("User-Agent", ua)
            .timeout(Duration::from_secs(20))
            .call()
            .map_err(|e| match e {
                // Subscription URLs can contain access tokens. Keep them out of HTTP errors.
                ureq::Error::Status(code, _) => format!("HTTP {code}"),
                ureq::Error::Transport(t) => format!("Network error: {}", t.kind()),
            })?;
        let userinfo = resp.header("subscription-userinfo").map(String::from);
        let title = crate::formats::subscription_title(resp.header("profile-title"), resp.header("content-disposition"));
        // into_string() stops at 10 MB, enough for any subscription.
        let body = resp.into_string().map_err(|e| e.to_string())?;
        Ok(Fetched { body, userinfo, title })
    })
    .await
    .map_err(|e| e.to_string())?
}

impl Controller {
    pub fn load() -> Self {
        let fd_limit = crate::util::raise_fd_limit();
        let dir = store::data_dir();
        let permissions = store::protect_data(&dir);
        #[cfg(not(target_os = "linux"))]
        let kill_armed = dir.join(KILL_FLAG).exists();
        #[cfg(target_os = "linux")]
        let kill_armed = crate::linux_tun::guard_routes().any()
            || (dir.join(KILL_FLAG).exists() && std::path::Path::new("/sys/class/net/Mosaic").exists());
        let mut state = store::load_state(&dir);
        for sub in &mut state.subscriptions {
            if let Some(error) = &mut sub.last_error {
                *error = crate::diag::strip_links(error);
            }
        }
        let test_url = normalize_test_url(&state.settings.test_url).unwrap_or(DEFAULT_TEST_URL);
        let repaired_test_url = test_url != state.settings.test_url;
        if repaired_test_url {
            state.settings.test_url = test_url.to_owned();
        }
        let disabled_legacy_lan = state.settings.allow_lan && !hub::valid_lan_password(&state.settings.lan_password);
        if disabled_legacy_lan {
            state.settings.allow_lan = false;
        }
        let logs = Arc::new(LogBuf::new(5000));
        logs.set_file(&dir.join("logs"));
        if let Err(e) = permissions {
            logs.error(format!("[app] could not secure the data directory: {e}"));
        }
        logs.push(format!(
            "[app] Mosaic {} started · {} · data {}",
            env!("CARGO_PKG_VERSION"),
            crate::diag::os_description(),
            dir.display()
        ));
        // A panic anywhere ends up in the log file too — the first thing to look at after a crash.
        {
            let logs = logs.clone();
            let prev = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                logs.error(format!("[panic] {info}"));
                prev(info);
            }));
        }
        if disabled_legacy_lan {
            logs.warn("[hub] LAN access disabled: configure a proxy password to enable it again");
        }
        let reset_proxy = state.proxy_dirty || sys::proxy_pending();
        if reset_proxy {
            match sys::unset_system_proxy() {
                Ok(()) => {
                    state.proxy_dirty = false;
                    logs.push("[hub] system proxy restored after an unclean shutdown");
                }
                Err(e) => logs.push(format!("[hub] could not reset the system proxy: {e}")),
            }
        }
        if repaired_test_url || reset_proxy {
            if let Err(e) = store::save_state(&dir, &state) {
                logs.error(format!("[settings] could not save repaired settings: {e}"));
            }
        }
        logs.push(format!("[hub] data: {}", dir.display()));
        if let Some((old, new)) = fd_limit {
            if new != old {
                logs.push(format!("[hub] open files limit: {old} → {new}"));
            } else if new < 8192 {
                logs.push(format!("[hub] open files limit is only {new}; with many connections Mosaic may hit \"Too many open files\""));
            }
        }
        #[cfg(target_os = "linux")]
        {
            for l in crate::linux::install_bundled(&engines::bundled_copy_dir()) {
                logs.push(l);
            }
            if sys::is_admin() {
                logs.push(
                    "[hub] Mosaic is running as root: the system proxy is then set for root, not for your desktop user. \
                     Start Mosaic as your normal user — TUN asks for the password itself.",
                );
            }
        }
        let close_to_tray = AtomicBool::new(state.settings.close_to_tray);
        let stats = Arc::new(Stats::default());
        stats.set_logs(logs.clone());
        stats.set_verbose(state.settings.verbose_log);
        if state.settings.verbose_log {
            logs.push("[app] verbose log is on: every connection is written to the log");
        }
        #[cfg(target_os = "linux")]
        for l in kill_switch_startup_report(kill_armed) {
            logs.push(l);
        }
        #[cfg(windows)]
        if kill_armed {
            logs.push("[killswitch] the last session did not end normally: the block (firewall filters) stays until you connect or press “Unblock”");
        }
        Self {
            inner: Mutex::new(Inner { state, session: None, latency: HashMap::new(), subscription_requests: HashMap::new() }),
            engine_update: Mutex::new(()),
            revision: std::sync::atomic::AtomicU64::new(0),
            stats,
            logs,
            close_to_tray,
            manual_only: false,
            smart_kick: AtomicBool::new(true),
            check_kick: AtomicBool::new(false),
            app_update: std::sync::Mutex::new(None),
            tun_fd: std::sync::Mutex::new(None),
            cancel_dns: tokio::sync::Notify::new(),
            site_check: Mutex::new(()),
            cancel_site_check: tokio::sync::Notify::new(),
            progress: std::sync::Mutex::new(Progress::default()),
            health: std::sync::Mutex::new(Health { state: "unknown", ..Default::default() }),
            route_health: std::sync::Mutex::new(HashMap::new()),

            kill_armed: AtomicBool::new(kill_armed),
            dir,
            // Android and Linux grant the network permissions outside the desktop process.
            admin: sys::is_admin() || cfg!(any(target_os = "android", target_os = "linux")),
        }
    }

    pub fn is_admin(&self) -> bool {
        self.admin
    }

    /// Android: hand over the VPN interface (from VpnService.Builder.establish().detachFd())
    /// used by the next TUN connect. Mosaic owns and closes it.
    /// Returns the previous descriptor if it was never used.
    pub fn set_tun_fd(&self, fd: Option<i32>) -> Option<i32> {
        std::mem::replace(&mut *self.tun_fd.lock().unwrap(), fd)
    }

    /// Android: Go engines cannot use the system resolver there, so node servers
    /// are resolved by Mosaic and handed to the engines as IP addresses
    /// (with the original name kept for TLS SNI and HTTP Host).
    async fn pin_servers(&self, nodes: Vec<Node>, dns: &str) -> Vec<Node> {
        let resolver = Arc::new(Resolver::udp_from_setting(dns));
        let mut names = HashSet::new();
        let mut pending = nodes.iter().filter(|n| n.server.parse::<std::net::IpAddr>().is_err())
            .map(|n| n.server.to_ascii_lowercase()).filter(|name| names.insert(name.clone()));
        let mut tasks = JoinSet::new();
        let mut resolved = HashMap::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(16);
        loop {
            while tasks.len() < 12 {
                let Some(host) = pending.next() else { break };
                let resolver = resolver.clone();
                tasks.spawn(async move {
                    let ips = resolver.resolve(&host).await.unwrap_or_default();
                    (host, ips)
                });
            }
            match tokio::time::timeout_at(deadline, tasks.join_next()).await {
                Ok(Some(Ok((name, ips)))) => {
                    if let Some(ip) = ips.iter().find(|i| i.is_ipv4()).or_else(|| ips.first()) {
                        resolved.insert(name, ip.to_string());
                    }
                }
                Ok(Some(Err(_))) => continue,
                _ => break,
            }
        }
        nodes.into_iter().map(|n| match resolved.get(&n.server.to_ascii_lowercase()) {
            Some(ip) => pin_node(n, ip.clone()),
            None => n,
        }).collect()
    }

    pub async fn settings(&self) -> Settings {
        self.inner.lock().await.state.settings.clone()
    }

    /// Apply the configured start-up mode before an automatic connect.
    /// TUN without administrator rights falls back to the system proxy.
    pub async fn prepare_startup(&self) {
        let mut g = self.inner.lock().await;
        let wanted = match g.state.settings.startup_mode {
            StartupMode::Last => return,
            StartupMode::SystemProxy => Mode::SystemProxy,
            StartupMode::Proxy => Mode::Proxy,
            StartupMode::Tun if self.admin => Mode::Tun,
            StartupMode::Tun => {
                self.logs.push("[app] start-up mode is TUN, but Mosaic runs without administrator rights — using the system proxy");
                Mode::SystemProxy
            }
        };
        if g.state.settings.mode != wanted {
            g.state.settings.mode = wanted;
            let _ = self.save(&g.state);
        }
    }

    fn save(&self, st: &State) -> Result<(), String> {
        store::save_state(&self.dir, st).map(|_| {
            self.revision.fetch_add(1, Relaxed);
        }).map_err(|e| {
            let error = format!("Could not save settings: {e}");
            self.logs.error(format!("[settings] {error}"));
            error
        })
    }

    fn commit_state(&self, inner: &mut Inner, state: State) -> Result<(), String> {
        self.save(&state)?;
        inner.state = state;
        Ok(())
    }

    fn commit_node_changes(&self, inner: &mut Inner, mut state: State) -> Result<(), String> {
        let selection_changed = state.selected != inner.state.selected;
        if selection_changed {
            if let Some(session) = &inner.session {
                if let Some(node) = state.nodes.iter().find(|n| session.upstreams.contains_key(&n.id)) {
                    state.selected = Some(node.id.clone());
                }
            }
        }
        self.commit_state(inner, state)?;
        let ids: HashSet<&str> = inner.state.nodes.iter().map(|n| n.id.as_str()).collect();
        inner.latency.retain(|id, _| ids.contains(id.as_str()));
        self.route_health.lock().unwrap().retain(|id, _| ids.contains(id.as_str()));
        if let Some(session) = inner.session.as_mut() {
            session.upstreams.retain(|id, _| ids.contains(id.as_str()));
            session.hub.update(routing_for(&inner.state, session));
            if selection_changed {
                self.set_health("unknown", None, None);
                self.check_kick.store(true, Relaxed);
            }
        }
        Ok(())
    }

    fn write_config(&self, name: &str, cfg: &Value) -> Result<PathBuf, String> {
        let dir = self.dir.join("run");
        #[cfg(windows)]
        let dir = if sys::is_admin() { sys::protected_run_dir()? } else { dir };
        let path = dir.join(format!("{name}.json"));
        let bytes = serde_json::to_vec_pretty(cfg).map_err(|e| e.to_string())?;
        store::write_private(&path, &bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        Ok(path)
    }

    /// Error message plus the engine's last log lines — usually the actual reason.
    fn engine_error(&self, msg: String, tag: &str) -> String {
        let tail = self.logs.tail_with(&format!("[{tag}]"), 6);
        if tail.is_empty() {
            msg
        } else {
            format!("{msg}\n{}", tail.join("\n"))
        }
    }

    /// Decode the geoip/geosite codes the rules use (cheap: only those codes).
    fn load_geo(&self, rules: &[Rule]) -> Arc<GeoData> {
        let (ip, site) = rules::geo_codes(rules);
        if ip.is_empty() && site.is_empty() {
            return Arc::new(GeoData::default());
        }
        let (data, warnings) = geo::load(&ip, &site);
        for w in warnings {
            self.logs.push(format!("[hub] {w}"));
        }
        for (code, set) in &data.site {
            if set.skipped_regex > 0 {
                self.logs.push(format!("[hub] geosite:{code}: {} regex entries skipped (not supported yet)", set.skipped_regex));
            }
        }
        Arc::new(data)
    }

    // ------------------------------------------------------------ queries

    /// Lightweight native UI observation. Skip ticks while a connect or update
    /// owns the lock. Never copy passwords, subscriptions or the node list here.
    pub fn desktop_status(&self) -> Option<DesktopStatus> {
        let g = self.inner.try_lock().ok()?;
        let health = self.health.lock().unwrap();
        let since = g.session.as_ref().map(|s| s.started_ms);
        let kill = match (self.kill_armed.load(Relaxed), since) {
            (false, _) => "off",
            (true, Some(_)) => "armed",
            (true, None) => "blocking",
        };
        Some(DesktopStatus {
            revision: self.revision.load(Relaxed),
            since,
            kill,
            degraded: health.state == "degraded",
            latency: health.ms,
            partial: since.is_some() && self.route_health.lock().unwrap().values().any(|entry| entry.state == "down"),
        })
    }

    pub async fn snapshot(&self) -> Snapshot {
        let mut g = self.inner.lock().await;
        self.check_session(&mut g).await;
        let st = &g.state;
        let nodes = st
            .nodes
            .iter()
            .map(|n| {
                let eff = n.effective_engine();
                NodeView {
                    node: n.clone(),
                    summary: n.summary(),
                    supported: n.supported_engines(),
                    effective: eff.as_ref().ok().copied(),
                    effective_error: eff.err(),
                    latency: g.latency.get(&n.id).cloned(),
                }
            })
            .collect();
        let s = g.session.as_ref();
        let status = Status {
            connected: s.is_some(),
            mode: s.map(|s| s.mode),
            since_ms: s.map(|s| s.started_ms),
            up: self.stats.up.load(Relaxed),
            down: self.stats.down.load(Relaxed),
            active_conns: self.stats.active_count(),
            listen_port: s.map(|s| s.hub.port),
            lan: s.map_or(false, |s| s.lan),
            system_proxy: s.map_or(false, |s| s.system_proxy),
            tun: s.map_or(false, |s| s.tun_up()),
            dns_protected: s.is_some_and(|s| s.dns_verified),
            kill_switch: match (self.kill_armed.load(Relaxed), s.is_some()) {
                (false, _) => "off",
                (true, true) => "armed",
                (true, false) => "blocking",
            },
            health: if s.is_some() { self.health.lock().unwrap().clone() } else { Health { state: "unknown", ..Default::default() } },
            routes: self.routes_view(st, s.is_some()),
        };
        let engine_infos = EngineKind::ALL
            .iter()
            .map(|&k| EngineInfo {
                kind: k,
                name: k.label(),
                path: engines::find(k).map(|p| p.display().to_string()),
                running: s.map_or(false, |s| s.engines.iter().any(|p| p.kind == k)),
                pids: s
                    .map(|s| s.engines.iter().filter(|p| p.kind == k).filter_map(|p| p.pid).collect())
                    .unwrap_or_default(),
                nodes: s.map_or(0, |s| s.upstreams.values().filter(|u| u.engine == k).count()),
            })
            .collect();
        let (geoip_file, geosite_file) = geo::file_status();
        Snapshot {
            revision: self.revision.load(Relaxed),
            version: env!("CARGO_PKG_VERSION"),
            nodes,
            subscriptions: st.subscriptions.clone(),
            rules: st.rules.clone(),
            settings: st.settings.clone(),
            selected: st.selected.clone(),
            status,
            engines: engine_infos,
            is_admin: self.admin,
            data_dir: self.dir.display().to_string(),
            // The native stack: wintun (Windows), a VpnService descriptor (Android), mosaic-tun-helper (Linux).
            native_tun_available: cfg!(feature = "native-tun") && cfg!(any(windows, target_os = "android", target_os = "linux")),
            app_update: self.app_update.lock().unwrap().clone(),
            lan_ip: if st.settings.allow_lan { lan_ip() } else { None },
            geoip_file,
            geosite_file,
            platform: std::env::consts::OS,
            engine_updates: engines::UPDATABLE,
            engines_updated: engines::UPDATABLE && engines::has_updates(),
        }
    }

    pub fn connections(&self) -> Vec<ConnView> {
        self.stats.connections()
    }

    pub fn logs(&self) -> Vec<String> {
        self.logs.all()
    }

    /// Log records newer than `since` (for the Logs screen, polled incrementally).
    pub fn log_entries(&self, since: u64) -> Vec<crate::util::LogEntry> {
        self.logs.since(since)
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.dir.join("logs")
    }

    /// A report for diagnosing a problem, with servers, accounts and public addresses
    /// replaced (see `diag`). Safe to paste into an issue.
    pub async fn diagnostics(&self) -> String {
        use std::fmt::Write;
        let versions = self.engine_versions().await;
        let snap = self.snapshot().await;
        let secrets = {
            let g = self.inner.lock().await;
            crate::diag::secrets(&g.state)
        };
        let st = &snap.status;
        let mut r = String::new();
        let _ = writeln!(r, "Mosaic diagnostic report");
        let _ = writeln!(r, "generated: {}", crate::util::fmt_utc(now_ms()));
        let _ = writeln!(r, "version:   {} ({})", snap.version, snap.platform);
        let _ = writeln!(r, "system:    {}", crate::diag::os_description());
        let _ = writeln!(r, "admin:     {}", snap.is_admin);
        let _ = writeln!(r, "\n## Status");
        let _ = writeln!(
            r,
            "connected: {} · mode {:?} · TUN up {} · system proxy {} · DNS protected {}",
            st.connected, st.mode, st.tun, st.system_proxy, st.dns_protected
        );
        let _ = writeln!(r, "health: {} {:?} {}", st.health.state, st.health.ms, st.health.error.clone().unwrap_or_default());
        for rt in &st.routes {
            let _ = writeln!(
                r,
                "route: {}{} · {} · {:?} ms · {} · {}",
                rt.name,
                if rt.main { " (active)" } else { "" },
                rt.state,
                rt.ms,
                route_what(&rt.rules, rt.everything_else),
                rt.error.clone().unwrap_or_default()
            );
        }
        let _ = writeln!(r, "kill switch: {} · active connections {} · up {} B · down {} B", st.kill_switch, st.active_conns, st.up, st.down);
        let _ = writeln!(r, "\n## Engines");
        for e in &snap.engines {
            let v = versions.iter().find(|v| v.kind == e.kind).and_then(|v| v.version.clone()).unwrap_or_else(|| "?".into());
            let _ = writeln!(r, "{}: {} · found {} · running {} · nodes {}", e.name, v, e.path.is_some(), e.running, e.nodes);
        }
        let _ = writeln!(r, "\n## Settings");
        let mut settings = serde_json::to_value(&snap.settings).unwrap_or(Value::Null);
        if let Some(o) = settings.as_object_mut() {
            let n = o.get("apps").and_then(|a| a.as_array()).map_or(0, |a| a.len());
            o.insert("apps".into(), Value::String(format!("{n} apps")));
        }
        let _ = writeln!(r, "{}", serde_json::to_string_pretty(&settings).unwrap_or_default());
        let _ = writeln!(r, "\n## Nodes ({}), subscriptions ({}), rules ({})", snap.nodes.len(), snap.subscriptions.len(), snap.rules.len());
        for n in &snap.nodes {
            let lat = n.latency.as_ref().map(|l| match l.ms {
                Some(ms) => format!("{ms} ms"),
                None => format!("error: {}", l.error.clone().unwrap_or_default()),
            });
            let sel = if snap.selected.as_deref() == Some(n.node.id.as_str()) { "*" } else { " " };
            let _ = writeln!(
                r,
                "{sel} {} · {} · engine {:?} → {:?} · {}",
                n.node.name,
                n.summary,
                n.node.engine,
                n.effective,
                lat.unwrap_or_else(|| "not tested".into())
            );
        }
        for s in &snap.subscriptions {
            let _ = writeln!(r, "subscription {} · {} · updated {} · {}", s.name, s.url, crate::util::fmt_utc(s.updated_ms), s.last_error.clone().unwrap_or_else(|| "ok".into()));
        }
        let mut kinds: std::collections::BTreeMap<String, usize> = Default::default();
        for rule in &snap.rules {
            *kinds.entry(format!("{:?}→{}", rule.kind, rule.target)).or_default() += 1;
        }
        let _ = writeln!(r, "rules: {}", kinds.iter().map(|(k, n)| format!("{k} ×{n}")).collect::<Vec<_>>().join(", "));
        let _ = writeln!(r, "\n## Kill switch and routes");
        let _ = writeln!(r, "marker: {} · setting {} · mode {:?}", self.dir.join(KILL_FLAG).exists(), snap.settings.kill_switch, snap.settings.mode);
        #[cfg(target_os = "linux")]
        {
            let _ = writeln!(r, "{}", crate::linux_tun::route_check().summary());
            let _ = writeln!(r, "Tailscale UDP: {}", crate::linux_tun::marked_udp_route().unwrap_or_else(|| "unknown (iproute2 did not answer)".into()));
            for l in crate::linux_tun::ip_snapshot() {
                let _ = writeln!(r, "{l}");
            }
        }
        let errors = self.stats.recent_errors(40);
        let _ = writeln!(r, "\n## Recent failed connections ({})", errors.len());
        for c in &errors {
            let _ = writeln!(
                r,
                "{} {} {}→ {}:{} · rule {} → {} · {}",
                crate::util::fmt_utc(c.started_ms),
                c.network,
                c.process.as_deref().map(|p| format!("{p} ")).unwrap_or_default(),
                c.host,
                c.port,
                c.rule,
                c.outbound,
                c.error.clone().unwrap_or_default()
            );
        }
        // The log: the per-connection lines ("verbose log") are capped, so they do not push
        // out what happened to the hub, the engines and the TUN.
        let entries = self.logs.since(0);
        let conn: Vec<u64> = entries.iter().filter(|e| e.source == "conn").map(|e| e.seq).collect();
        let keep_conn: std::collections::HashSet<u64> = conn.iter().skip(conn.len().saturating_sub(400)).copied().collect();
        let picked: Vec<&crate::util::LogEntry> = entries.iter().filter(|e| e.source != "conn" || keep_conn.contains(&e.seq)).collect();
        let picked = &picked[picked.len().saturating_sub(2000)..];
        let _ = writeln!(r, "\n## Log (latest {} lines)", picked.len());
        for e in picked {
            let _ = writeln!(r, "{} {:<5} [{}] {}", crate::util::fmt_utc(e.ts), e.level.to_uppercase(), e.source, e.msg);
        }
        crate::diag::redact(&r, &secrets)
    }

    /// Write the report to the Downloads folder; returns its path.
    pub async fn save_diagnostics(&self) -> Result<(String, String), String> {
        let text = self.diagnostics().await;
        let dir = crate::diag::downloads_dir(&self.logs_dir());
        let stamp = crate::util::fmt_utc(now_ms()).replace([':', '-'], "").replace('T', "-");
        let path = dir.join(format!("mosaic-report-{}.txt", &stamp[..15]));
        std::fs::write(&path, &text).map_err(|e| format!("{}: {e}", path.display()))?;
        self.logs.push(format!("[app] diagnostic report saved: {}", path.display()));
        Ok((path.display().to_string(), text))
    }

    pub async fn engine_versions(&self) -> Vec<EngineVersion> {
        let mut out = Vec::new();
        for k in EngineKind::ALL {
            let version = match engines::find(k) {
                Some(exe) => process::version(&exe).await,
                None => None,
            };
            out.push(EngineVersion { kind: k, version });
        }
        out
    }

    // ------------------------------------------------------------ nodes & subscriptions

    pub async fn import_text(&self, text: &str) -> Result<ImportSummary, String> {
        let res = links::parse_text(text);
        let mut g = self.inner.lock().await;
        let mut state = g.state.clone();
        let (added, updated) = merge_nodes(&mut state, res.nodes, None);
        self.commit_state(&mut g, state)?;
        if g.session.is_some() && added > 0 {
            self.logs.push("[hub] new nodes become available after reconnecting");
        }
        Ok(ImportSummary { added, updated, errors: res.errors })
    }

    pub async fn add_subscription(&self, url: &str) -> Result<ImportSummary, String> {
        let url = url.trim().to_string();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err("A subscription URL must start with http:// or https://".into());
        }
        self.refresh_subscription(&url, true).await
    }

    pub async fn update_subscription(&self, url: &str) -> Result<ImportSummary, String> {
        self.refresh_subscription(url, false).await
    }

    async fn refresh_subscription(&self, url: &str, add: bool) -> Result<ImportSummary, String> {
        let request = Arc::new(());
        let ua = {
            let mut g = self.inner.lock().await;
            if !g.state.subscriptions.iter().any(|s| s.url == url) {
                if !add {
                    return Err("Subscription not found".into());
                }
                let mut state = g.state.clone();
                state.subscriptions.push(Subscription {
                    url: url.to_owned(),
                    name: host_of(url),
                    upload: None,
                    download: None,
                    total: None,
                    expire: None,
                    updated_ms: 0,
                    last_error: None,
                });
                self.commit_state(&mut g, state)?;
            }
            g.subscription_requests.insert(url.to_owned(), request.clone());
            g.state.settings.user_agent.clone()
        };
        let fetched = fetch(url.to_string(), ua).await;
        let mut g = self.inner.lock().await;
        if !g.subscription_requests.get(url).is_some_and(|latest| Arc::ptr_eq(latest, &request)) {
            return Err("Subscription changed before the download finished".into());
        }
        g.subscription_requests.remove(url);
        let mut state = g.state.clone();
        let subscription = state.subscriptions.iter_mut().find(|s| s.url == url).ok_or("Subscription not found")?;
        let fetched = match fetched {
            Ok(f) => f,
            Err(e) => {
                subscription.last_error = Some(e.clone());
                self.commit_state(&mut g, state)?;
                return Err(format!("Could not download the subscription: {e}"));
            }
        };
        let res = links::parse_text(&fetched.body);
        if res.nodes.is_empty() {
            let why = if res.errors.is_empty() { "empty response" } else { "invalid or unsupported configuration" }.to_owned();
            subscription.last_error = Some(why.clone());
            self.commit_state(&mut g, state)?;
            return Err(format!("No supported nodes in the subscription ({why})"));
        }
        subscription.updated_ms = now_ms();
        subscription.last_error = None;
        if let Some(ui) = fetched.userinfo.as_deref().map(crate::formats::parse_userinfo) {
            subscription.upload = ui.upload;
            subscription.download = ui.download;
            subscription.total = ui.total;
            subscription.expire = ui.expire;
        }
        if let Some(title) = fetched.title {
            subscription.name = title;
        }
        if res.errors.is_empty() {
            let ids: HashSet<String> = res.nodes.iter().map(|n| source_id(&state, n, Some(url))).collect();
            state.nodes.retain(|n| n.source.as_deref() != Some(url) || ids.contains(&n.id));
        } else {
            let warning = format!("Partial update: {} import errors; previous nodes retained", res.errors.len());
            self.logs.warn(format!("[subs] {warning}"));
            subscription.last_error = Some(warning);
        }
        let (added, updated) = merge_nodes(&mut state, res.nodes, Some(url));
        self.commit_node_changes(&mut g, state)?;
        Ok(ImportSummary { added, updated, errors: res.errors })
    }

    pub async fn update_all_subscriptions(&self) -> ImportSummary {
        let urls: Vec<String> = self.inner.lock().await.state.subscriptions.iter().map(|s| s.url.clone()).collect();
        let mut total = ImportSummary::default();
        for url in urls {
            match self.update_subscription(&url).await {
                Ok(s) => {
                    total.added += s.added;
                    total.updated += s.updated;
                    total.errors.extend(s.errors);
                }
                Err(e) => total.errors.push(format!("{}: {e}", host_of(&url))),
            }
        }
        total
    }

    pub async fn remove_subscription(&self, url: &str) -> Result<(), String> {
        let mut g = self.inner.lock().await;
        let mut state = g.state.clone();
        state.subscriptions.retain(|s| s.url != url);
        state.nodes.retain(|n| n.source.as_deref() != Some(url));
        fix_selection(&mut state);
        self.commit_node_changes(&mut g, state)?;
        g.subscription_requests.remove(url);
        Ok(())
    }

    pub async fn remove_node(&self, id: &str) -> Result<(), String> {
        let mut g = self.inner.lock().await;
        let mut state = g.state.clone();
        state.nodes.retain(|n| n.id != id);
        fix_selection(&mut state);
        self.commit_node_changes(&mut g, state)
    }

    /// Manual choice of the active node. Turns Smart Connect off.
    pub async fn select_node(&self, id: &str) -> Result<(), String> {
        self.select_inner(id, None).await
    }

    /// Instant switch: TCP and UDP both follow the routing table, so nothing restarts.
    async fn select_inner(&self, id: &str, smart: Option<(u64, u64)>) -> Result<(), String> {
        let mut g = self.inner.lock().await;
        let manual = smart.is_none();
        if let Some((started, revision)) = smart {
            if !self.smart_enabled(&g.state.settings) || self.revision.load(Relaxed) != revision
                || !g.session.as_ref().is_some_and(|s| s.started_ms == started && s.upstreams.contains_key(id)) {
                return Err("Selection changed during Smart Connect test".into());
            }
        }
        let name = g.state.nodes.iter().find(|n| n.id == id).map(|n| n.name.clone()).ok_or("node not found")?;
        let disable_smart = manual && self.smart_enabled(&g.state.settings);
        let mut state = g.state.clone();
        if disable_smart {
            state.settings.smart_connect = false;
        }
        state.selected = Some(id.to_string());
        self.commit_state(&mut g, state)?;
        if disable_smart {
            self.logs.push("[smart] Smart Connect turned off: a node was chosen manually");
        }
        if g.session.as_ref().is_some_and(|s| !s.upstreams.contains_key(id)) {
            // Added after connecting: its engine is not running yet — reconnect to start it.
            drop(g);
            self.logs.push(format!("[hub] '{name}' was added after connecting — reconnecting to start it"));
            self.drop_session().await;
            return self.connect().await;
        }
        let inner = &mut *g;
        if let Some(s) = inner.session.as_ref() {
            s.hub.update(routing_for(&inner.state, s));
            self.logs.push(format!("[hub] active node → {name}"));
            if manual {
                // A new node: unconfirmed until the next check, which comes right away.
                self.set_health("unknown", None, None);
                self.check_kick.store(true, Relaxed);
            }
        }
        Ok(())
    }

    /// Save an edited node. The id stays (rules that send traffic to it keep working); the
    /// share link it came from no longer describes it and is dropped. A running node is
    /// restarted only if something besides its name changed.
    pub async fn update_node(&self, node: Node) -> Result<(), String> {
        self.update_node_at(node, None).await
    }

    pub async fn update_node_at(&self, mut node: Node, revision: Option<u64>) -> Result<(), String> {
        node.name = node.name.trim().to_string();
        node.server = node.server.trim().trim_matches(|c| c == '[' || c == ']').to_string();
        if node.server.is_empty() || node.server.contains(char::is_whitespace) {
            return Err("Enter the server address".into());
        }
        if node.port == 0 {
            return Err("Enter a port from 1 to 65535".into());
        }
        if node.name.is_empty() {
            node.name = format!("{}:{}", node.server, node.port);
        }
        node.effective_engine()?;
        let restart = {
            let mut g = self.inner.lock().await;
            if revision.is_some_and(|v| v != self.revision.load(Relaxed)) {
                return Err("Profile changed. Reopen the editor.".into());
            }
            let old = g.state.nodes.iter().find(|n| n.id == node.id).cloned().ok_or("node not found")?;
            node.source = old.source.clone();
            let same = |a: &Node, b: &Node| {
                a.server == b.server && a.port == b.port && a.protocol == b.protocol && a.transport == b.transport && a.security == b.security && a.engine == b.engine
            };
            let only_name = same(&old, &node);
            node.link = if only_name { old.link.clone() } else { String::new() };
            let mut state = g.state.clone();
            if let Some(n) = state.nodes.iter_mut().find(|n| n.id == node.id) {
                *n = node.clone();
            }
            self.commit_state(&mut g, state)?;
            self.logs.push(format!(
                "[nodes] '{}' edited{}",
                node.name,
                if old.name != node.name { format!(" (was '{}')", old.name) } else { String::new() }
            ));
            let inner = &mut *g;
            match inner.session.as_mut() {
                Some(s) if s.upstreams.contains_key(&node.id) => {
                    if only_name {
                        if let Some(u) = s.upstreams.get_mut(&node.id) {
                            u.name = node.name.clone();
                        }
                        s.hub.update(routing_for(&inner.state, s));
                        false
                    } else {
                        true
                    }
                }
                _ => false,
            }
        };
        if restart {
            self.logs.push("[hub] an active node was edited — restarting engines");
            self.drop_session().await;
            self.connect().await?;
        }
        Ok(())
    }

    pub async fn set_node_engine(&self, id: &str, choice: EngineChoice) -> Result<(), String> {
        let running = {
            let mut g = self.inner.lock().await;
            let mut state = g.state.clone();
            let n = state.nodes.iter_mut().find(|n| n.id == id).ok_or("node not found")?;
            n.engine = choice;
            n.effective_engine()?;
            self.commit_state(&mut g, state)?;
            g.session.is_some()
        };
        if running {
            self.logs.push("[hub] node engine changed — restarting engines");
            self.drop_session().await;
            self.connect().await?;
        }
        Ok(())
    }

    // ------------------------------------------------------------ rules & settings

    pub async fn preview_route(&self, request: RoutePreviewRequest) -> Result<hub::RoutePreview, String> {
        let input = request.host.trim();
        let host = input.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(input);
        let is_ip = host.parse::<std::net::IpAddr>().is_ok();
        let is_domain = input == host && host.trim_end_matches('.').split('.').all(|label| {
            !label.is_empty() && label.len() <= 63
                && label.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '_')
        });
        if host.len() > 253 || (!is_ip && !is_domain) || request.port == 0 {
            return Err("Enter a domain or IP address and a port between 1 and 65535".into());
        }
        let application = request.application.as_deref().map(str::trim).filter(|p| !p.is_empty()).map(str::to_ascii_lowercase);
        let mut routing = Routing::basic(request.rules, &request.final_target);
        {
            let g = self.inner.lock().await;
            let st = &g.state;
            routing.strategy = st.settings.domain_strategy;
            routing.selected = st.selected.as_ref().filter(|id| st.nodes.iter().any(|n| &n.id == *id))
                .cloned().or_else(|| st.nodes.first().map(|n| n.id.clone()));
            // Preview the configured node rather than its current connection or latency.
            routing.upstreams = st.nodes.iter().filter_map(|n| {
                let engine = n.effective_engine().ok()?;
                Some((n.id.clone(), Upstream { port: 0, name: n.name.clone(), engine, udp: n.protocol.udp() }))
            }).collect();
        }
        let (ip, site) = rules::geo_codes(&routing.rules);
        let (data, warnings) = if ip.is_empty() && site.is_empty() {
            (GeoData::default(), Vec::new())
        } else {
            tokio::task::spawn_blocking(move || geo::load(&ip, &site)).await.map_err(|e| e.to_string())?
        };
        routing.geo = Arc::new(data);
        let mut result = routing.preview(host, request.port, application.as_deref());
        result.geo_warnings = warnings;
        Ok(result)
    }

    pub async fn set_rules(&self, rules: Vec<Rule>, final_target: String) -> Result<(), String> {
        let mut g = self.inner.lock().await;
        let mut state = g.state.clone();
        state.rules = rules;
        state.settings.final_target = final_target;
        self.commit_state(&mut g, state)?;
        // A rule now sends traffic to a node added after connecting: without its engine the
        // rule would block that traffic — reconnect so that it runs.
        let not_running: Vec<String> = match g.session.as_ref() {
            Some(s) => {
                let finals = std::iter::once(g.state.settings.final_target.as_str());
                let targets: Vec<&str> = g.state.rules.iter().filter(|r| r.enabled).map(|r| r.target.as_str()).chain(finals).collect();
                g.state
                    .nodes
                    .iter()
                    .filter(|n| !s.upstreams.contains_key(&n.id) && targets.iter().any(|t| t.strip_prefix("node:") == Some(n.id.as_str())))
                    .map(|n| n.name.clone())
                    .collect()
            }
            None => Vec::new(),
        };
        if !not_running.is_empty() {
            self.logs.push(format!("[hub] rules use {} added after connecting — reconnecting to start it", not_running.join(", ")));
            self.drop_session_locked(&mut g).await;
            return self.connect_locked(&mut g).await;
        }
        let geo = if g.session.is_some() { Some(self.load_geo(&g.state.rules)) } else { None };
        let inner = &mut *g;
        if let (Some(s), Some(geo)) = (inner.session.as_mut(), geo) {
            s.geo = geo;
            s.hub.update(routing_for(&inner.state, s));
            self.logs.push("[hub] rules applied");
        }
        Ok(())
    }

    /// Disable automatic selection for this client without overwriting the
    /// preference in the shared profile used by other frontends.
    pub fn manual_selection_only(mut self) -> Self {
        self.manual_only = true;
        self
    }

    fn smart_enabled(&self, settings: &Settings) -> bool {
        !self.manual_only && settings.smart_connect
    }

    /// Turn Smart Connect on or off (on: re-test right away).
    pub async fn set_smart(&self, on: bool) -> Result<(), String> {
        if self.manual_only { return Err("Manual selection only".into()); }
        let mut g = self.inner.lock().await;
        let mut state = g.state.clone();
        state.settings.smart_connect = on;
        self.commit_state(&mut g, state)?;
        self.smart_kick.store(on, Relaxed);
        self.logs.push(if on { "[smart] Smart Connect on" } else { "[smart] Smart Connect off" });
        Ok(())
    }

    // ------------------------------------------------------------ updates

    pub async fn check_app_update(&self) -> Option<AppUpdate> {
        match updates::check_app().await {
            Ok(u) => {
                if let Some(u) = &u {
                    self.logs.push(format!("[update] Mosaic {} is available", u.version));
                }
                *self.app_update.lock().unwrap() = u.clone();
                u
            }
            Err(e) => {
                self.logs.push(format!("[update] cannot check for updates: {e}"));
                None
            }
        }
    }

    /// Download the new installer (checksum verified); the UI then runs it.
    pub async fn download_app_update(&self) -> Result<PathBuf, String> {
        #[cfg(windows)]
        if sys::is_admin() {
            return Err("Close the administrator session and update Mosaic from an ordinary session".into());
        }
        let dir = std::env::temp_dir().join("mosaic-update");
        let p = updates::download_app_installer(&dir).await?;
        self.logs.push(format!("[update] installer downloaded: {}", p.display()));
        Ok(p)
    }

    pub async fn check_engine_updates(&self) -> Vec<EngineUpdate> {
        let mut out = Vec::new();
        if !engines::UPDATABLE {
            return out;
        }
        for kind in EngineKind::ALL {
            let current = match engines::find(kind) {
                Some(exe) => process::version(&exe).await,
                None => None,
            };
            let (latest, error) = match updates::engine_latest(kind).await {
                Ok(r) => (Some(r.tag), None),
                Err(e) => (None, Some(e)),
            };
            let available = match (&latest, &current) {
                (Some(l), Some(c)) => updates::is_newer(l, c),
                (Some(_), None) => true,
                _ => false,
            };
            out.push(EngineUpdate { kind, current, latest, available, error });
        }
        out
    }

    /// Start the nodes served by `kind` once to prove the engine works with our configs.
    async fn validate_engine(&self, kind: EngineKind) -> Result<(), String> {
        let nodes: Vec<Node> = {
            let g = self.inner.lock().await;
            g.state.nodes.iter().filter(|n| n.effective_engine().ok() == Some(kind)).cloned().collect()
        };
        if nodes.is_empty() {
            return Ok(());
        }
        let (procs, ups) = self.start_engines(&nodes, &mut HashMap::new()).await?;
        for p in procs {
            p.stop().await;
        }
        if ups.len() != nodes.len() {
            Err(format!("{} started only {} of {} nodes", kind.label(), ups.len(), nodes.len()))
        } else {
            Ok(())
        }
    }

    /// Install the latest engine release. Verified download → staged → swapped
    /// in → checked with your nodes (and reconnected if you were connected).
    /// Any failure restores the previous version.
    pub async fn update_engine(&self, kind: EngineKind) -> Result<String, String> {
        #[cfg(windows)]
        if sys::is_admin() {
            return Err("Close the administrator session and update Mosaic from an ordinary session".into());
        }
        if !engines::UPDATABLE {
            return Err("engines are updated together with the app on this platform".into());
        }
        let _update = self.engine_update.lock().await;
        let staging = self.dir.join("engines.staging").join(kind.slug());
        let backup_root = self.dir.join("engines.bak");
        std::fs::create_dir_all(&backup_root).map_err(|e| e.to_string())?;
        let backup = backup_root.join(format!("{}-{}-{}", kind.slug(), std::process::id(), now_ms()));
        let target = engines::updated_dir();
        self.logs.push(format!("[update] downloading the latest {}…", kind.label()));
        let (tag, files) = updates::stage_engine(kind, &staging).await?;
        if process::version(&staging.join(kind.exe_name())).await.is_none() {
            return Err(format!("{} {tag} does not start on this system", kind.label()));
        }
        let was_connected = self.is_connected().await;
        if was_connected {
            self.drop_session().await;
        }
        let swap = match updates::EngineSwap::install(&files, &staging, &target, &backup) {
            Ok(swap) => swap,
            Err(e) => {
                if was_connected {
                    self.connect().await.map_err(|reconnect| format!("{e}; reconnect failed: {reconnect}"))?;
                }
                return Err(format!("could not replace files: {e}"));
            }
        };
        let mut check = self.validate_engine(kind).await;
        if check.is_ok() && was_connected {
            check = self.connect().await;
        }
        if let Err(e) = check {
            self.logs.push(format!("[update] {} {tag} failed ({e}) — restoring the previous version", kind.label()));
            swap.rollback().map_err(|undo| format!("{e}; rollback failed: {undo}. Backup: {}", backup.display()))?;
            let _ = std::fs::remove_dir(&backup);
            if was_connected {
                self.connect().await.map_err(|reconnect| format!("{e}; the previous version was restored, but reconnect failed: {reconnect}"))?;
            }
            return Err(format!("{} {tag} did not work with your nodes; the previous version was restored. {e}", kind.label()));
        }
        let _ = std::fs::remove_dir_all(&backup);
        let _ = std::fs::remove_dir_all(&staging);
        self.logs.push(format!("[update] {} updated to {tag}", kind.label()));
        Ok(tag)
    }

    /// Forget all updated engines and use the ones shipped with Mosaic.
    pub async fn reset_engines(&self) -> Result<(), String> {
        if !engines::UPDATABLE {
            return Ok(());
        }
        let _update = self.engine_update.lock().await;
        let was_connected = self.is_connected().await;
        if was_connected {
            self.drop_session().await;
        }
        let res = match std::fs::remove_dir_all(engines::updated_dir()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        };
        self.logs.push("[update] using the engines shipped with Mosaic");
        if was_connected {
            self.connect().await?;
        }
        res
    }

    // ------------------------------------------------------------ background work

    /// Smart Connect and scheduled subscription refresh. Run once per process,
    /// e.g. `tokio::spawn(ctl.clone().run_background())`.
    pub async fn run_background(self: Arc<Self>) {
        let (_stop, stopped) = tokio::sync::oneshot::channel();
        self.run_background_until(stopped).await;
    }

    /// Exit between operations. Dropping a reconnect halfway through can leave
    /// a system proxy or an engine without its owning session.
    pub async fn run_background_until(self: Arc<Self>, mut stopped: tokio::sync::oneshot::Receiver<()>) {
        let mut tick: u64 = 0;
        let mut fails = 0u32;
        let mut last_full: Option<Instant> = None;
        let mut sub_attempts: HashMap<String, Instant> = HashMap::new();
        loop {
            tokio::select! {
                _ = &mut stopped => return,
                _ = tokio::time::sleep(Duration::from_secs(10)) => {}
            }
            tick += 1;
            let settings = {
                let mut g = self.inner.lock().await;
                self.check_session(&mut g).await;
                g.state.settings.clone()
            };

            // Subscriptions: check every 10 minutes (and 10 s after start).
            if settings.sub_update_hours > 0 && (tick == 1 || tick % 60 == 0) {
                let max_age = settings.sub_update_hours as u64 * 3600 * 1000;
                let subs: Vec<Subscription> = self.inner.lock().await.state.subscriptions.clone();
                for sub in subs {
                    if stopped.try_recv().is_ok() { return; }
                    let stale = now_ms().saturating_sub(sub.updated_ms) > max_age;
                    let recently_tried = sub_attempts.get(&sub.url).map_or(false, |t| t.elapsed() < Duration::from_secs(3600));
                    if stale && !recently_tried {
                        sub_attempts.insert(sub.url.clone(), Instant::now());
                        match self.update_subscription(&sub.url).await {
                            Ok(r) => self.logs.push(format!("[subs] {} refreshed: {} new, {} updated", host_of(&sub.url), r.added, r.updated)),
                            Err(e) => self.logs.push(format!("[subs] {}: {e}", host_of(&sub.url))),
                        }
                    }
                }
            }

            if stopped.try_recv().is_ok() { return; }
            // Mosaic updates: 30 s after start, then daily.
            // Android: new versions come as an APK, not through the in-app installer.
            if settings.check_updates && !cfg!(target_os = "android") && (tick == 3 || tick % 8640 == 0) {
                self.check_app_update().await;
            }

            if stopped.try_recv().is_ok() { return; }
            if self.smart_enabled(&settings) {
                let kicked = self.smart_kick.swap(false, Relaxed);
                if kicked {
                    last_full = None;
                    fails = 0;
                }
                self.smart_tick(&settings, tick, &mut fails, &mut last_full).await;
            } else {
                last_full = None;
                // Real traffic through the active node keeps failing: check it now.
                if let Some(name) = self.active_node_name().await {
                    if self.stats.node_fails(&name) >= 3 {
                        self.stats.take_node_fails(&name);
                        self.check_kick.store(true, Relaxed);
                    }
                }
                if tick % 2 == 0 || self.check_kick.swap(false, Relaxed) {
                    self.health_tick(&settings, &mut fails).await;
                }
            }
            self.routes_tick(&settings, tick).await;
        }
    }

    async fn active_node_name(&self) -> Option<String> {
        let g = self.inner.lock().await;
        let s = g.session.as_ref()?;
        g.state.selected.as_ref().and_then(|id| s.upstreams.get(id)).map(|u| u.name.clone())
    }

    /// The nodes rules send traffic to (besides the active one, which `health_tick` watches):
    /// every 20 s, right after connecting, and at once when their real traffic keeps failing.
    /// A node that fails twice in a row is "down": Home shows which rules stopped working.
    /// Their traffic is blocked then, not sent around the VPN — that is how routing works.
    async fn routes_tick(&self, settings: &Settings, tick: u64) {
        let (used, upstreams, selected, names) = {
            let g = self.inner.lock().await;
            let Some(s) = g.session.as_ref() else { return };
            let names: HashMap<String, String> = g.state.nodes.iter().map(|n| (n.id.clone(), n.name.clone())).collect();
            (used_nodes(&g.state), s.upstreams.clone(), g.state.selected.clone(), names)
        };
        // Forget nodes the rules no longer use.
        self.route_health.lock().unwrap().retain(|id, _| used.iter().any(|(x, _, _)| x == id));
        if !probe_url_ok(&settings.test_url) {
            return;
        }
        let mut set = JoinSet::new();
        for (id, rules, rest) in used.iter().filter(|(id, _, _)| Some(id) != selected.as_ref()) {
            let Some(name) = names.get(id) else { continue }; // deleted: shown as such, nothing to check
            let what = route_what(rules, *rest);
            let Some(u) = upstreams.get(id) else {
                self.route_result(id, name, &what, &Err("the node is not running (its engine did not start)".into()));
                continue;
            };
            // Due: on schedule, while unconfirmed (new, or one failure), or when its traffic fails.
            let unconfirmed = self.route_health.lock().unwrap().get(id).map_or(true, |h| h.fails == 1 || h.state == "unknown");
            let traffic_fails = self.stats.node_fails(&u.name) >= 3;
            if !(tick % 2 == 0 || unconfirmed || traffic_fails) {
                continue;
            }
            if traffic_fails {
                self.stats.take_node_fails(&u.name);
            }
            let (id, name, port, url) = (id.clone(), name.clone(), u.port, settings.test_url.clone());
            set.spawn(async move {
                let r = Self::probe_node(port, &url).await;
                (id, name, what, r)
            });
        }
        while let Some(r) = set.join_next().await {
            if let Ok((id, name, what, r)) = r {
                self.route_result(&id, &name, &what, &r);
            }
        }
    }

    /// Record a check of a node used by rules; log when it goes down or comes back.
    fn route_result(&self, id: &str, name: &str, what: &str, r: &Result<(u32, Option<u32>), String>) {
        let mut map = self.route_health.lock().unwrap();
        let h = map.entry(id.to_string()).or_insert_with(|| RouteHealth { state: "unknown", ..Default::default() });
        let was = h.state;
        match r {
            Ok((ms, rtt)) => {
                *h = RouteHealth { state: "ok", ms: Some(rtt.unwrap_or(*ms)), error: None, fails: 0 };
            }
            Err(e) => {
                h.fails += 1;
                h.error = Some(e.clone());
                h.ms = None;
                if h.fails >= 2 {
                    h.state = "down";
                }
            }
        }
        let now = h.state;
        drop(map);
        if was != now && (now == "down" || was == "down") {
            if now == "down" {
                self.logs.warn(format!(
                    "[routes] '{name}' does not answer ({}): {what} — this traffic is blocked, it does not go around the VPN",
                    r.as_ref().err().cloned().unwrap_or_default()
                ));
            } else {
                self.logs.push(format!("[routes] '{name}' answers again — {what} work again"));
            }
        }
    }

    /// What a status line outside the app (the Android notification) needs: is the active node
    /// down, and which nodes the rules use do not answer. Cheap — no snapshot.
    pub async fn alerts(&self) -> serde_json::Value {
        let mut g = self.inner.lock().await;
        self.check_session(&mut g).await;
        let connected = g.session.is_some();
        let main = g.state.selected.as_ref().and_then(|id| g.state.nodes.iter().find(|n| &n.id == id)).map(|n| n.name.clone());
        let main_down = connected && self.health.lock().unwrap().state == "degraded";
        let down: Vec<String> = if connected {
            self.routes_view(&g.state, true).into_iter().filter(|r| !r.main && r.state == "down").map(|r| r.name).collect()
        } else {
            Vec::new()
        };
        serde_json::json!({ "connected": connected, "main": main, "main_down": main_down, "down": down })
    }

    /// Home's "routes": the active node and the nodes rules use, with their state.
    fn routes_view(&self, st: &State, connected: bool) -> Vec<RouteView> {
        let health = self.health.lock().unwrap().clone();
        let map = self.route_health.lock().unwrap();
        used_nodes(st)
            .into_iter()
            .map(|(id, rules, everything_else)| {
                let main = st.selected.as_deref() == Some(id.as_str());
                let node = st.nodes.iter().find(|n| n.id == id);
                let (state, ms, error) = match (connected, node, main) {
                    (_, None, _) => ("down", None, Some("this node was deleted — the rules that send traffic to it block it".to_string())),
                    (false, _, _) => ("unknown", None, None),
                    (true, _, true) => (if health.state == "degraded" { "down" } else { health.state }, health.ms, health.error.clone()),
                    (true, _, false) => map.get(&id).map(|h| (h.state, h.ms, h.error.clone())).unwrap_or(("unknown", None, None)),
                };
                RouteView {
                    name: node.map(|n| n.name.clone()).unwrap_or_else(|| "?".into()),
                    id,
                    main,
                    rules,
                    everything_else,
                    state,
                    ms,
                    error,
                }
            })
            .collect()
    }

    /// Without Smart Connect: check the active node every 20 s and show when it stops
    /// carrying traffic (two failures in a row), instead of a misleading "connected".
    async fn health_tick(&self, settings: &Settings, fails: &mut u32) {
        let port = {
            let g = self.inner.lock().await;
            let Some(s) = g.session.as_ref() else {
                *fails = 0;
                return;
            };
            g.state.selected.as_ref().and_then(|id| s.upstreams.get(id)).map(|u| u.port)
        };
        if !probe_url_ok(&settings.test_url) {
            return;
        }
        let Some(port) = port else {
            self.set_health("degraded", None, Some("the selected node is not running".into()));
            return;
        };
        match Self::probe_node(port, &settings.test_url).await {
            Ok((ms, _)) => {
                if *fails >= 2 {
                    self.logs.push("[check] the node answers again");
                }
                *fails = 0;
                self.set_health("ok", Some(ms), None);
            }
            Err(e) => {
                *fails += 1;
                if *fails == 2 {
                    self.logs.push(format!("[check] the node stopped answering: {e}"));
                }
                if *fails >= 2 {
                    self.set_health("degraded", None, Some(e));
                }
            }
        }
    }

    async fn smart_tick(&self, settings: &Settings, tick: u64, fails: &mut u32, last_full: &mut Option<Instant>) {
        let (upstreams, selected, started, revision) = {
            let g = self.inner.lock().await;
            match g.session.as_ref() {
                Some(s) if self.smart_enabled(&g.state.settings) => (s.upstreams.clone(), g.state.selected.clone(), s.started_ms, self.revision.load(Relaxed)),
                _ => return,
            }
        };
        if upstreams.is_empty() {
            return;
        }
        // Health check of the active node every 20 s.
        let mut current_ms: Option<u32> = None;
        if tick % 2 == 0 || last_full.is_none() {
            if let Some(u) = selected.as_ref().and_then(|id| upstreams.get(id)) {
                match hub::url_test(u.port, &settings.test_url).await {
                    Ok(ms) => {
                        *fails = 0;
                        current_ms = Some(ms);
                        self.set_health("ok", Some(ms), None);
                    }
                    Err(e) => {
                        *fails += 1;
                        if *fails >= 2 {
                            self.set_health("degraded", None, Some(e));
                        }
                    }
                }
            } else {
                *fails = 2;
            }
        }
        let full_due = last_full.map_or(true, |t| t.elapsed() >= Duration::from_secs(180));
        if !(full_due || *fails >= 2) {
            return;
        }
        *last_full = Some(Instant::now());
        let mut set = JoinSet::new();
        for (id, u) in &upstreams {
            let (id, port, url) = (id.clone(), u.port, settings.test_url.clone());
            set.spawn(async move { (id, hub::url_probe(port, &url).await) });
        }
        let mut results: Vec<(String, Result<(u32, Option<u32>), String>)> = Vec::new();
        while let Some(r) = set.join_next().await {
            if let Ok(x) = r {
                results.push(x);
            }
        }
        let now = now_ms();
        let revision = {
            let mut g = self.inner.lock().await;
            if !self.smart_enabled(&g.state.settings) || g.state.selected != selected
                || self.revision.load(Relaxed) != revision
                || g.session.as_ref().map(|s| s.started_ms) != Some(started) {
                *last_full = None;
                return;
            }
            for (id, r) in &results {
                let l = match r {
                    Ok((ms, rtt)) => Latency { ms: Some(*ms), rtt: *rtt, error: None, at_ms: now },
                    Err(e) => Latency { ms: None, rtt: None, error: Some(e.clone()), at_ms: now },
                };
                g.latency.insert(id.clone(), l);
            }
            self.revision.fetch_add(1, Relaxed).wrapping_add(1)
        };
        let best = results.iter().filter_map(|(id, r)| r.as_ref().ok().map(|(ms, _)| (id.clone(), *ms))).min_by_key(|(_, ms)| *ms);
        let Some((best_id, best_ms)) = best else {
            self.logs.push("[smart] no node answered the test");
            if *fails >= 2 {
                self.set_health("degraded", None, Some("no node answers".into()));
            }
            return;
        };
        let current = selected.as_ref().and_then(|id| results.iter().find(|(i, _)| i == id)).and_then(|(_, r)| r.as_ref().ok().map(|(ms, _)| *ms));
        let current = current.or(current_ms);
        let switch = match current {
            None => true,                                                   // active node is down
            Some(cur) => *fails >= 2 || cur > best_ms + best_ms * 3 / 10 + 50, // clearly faster
        };
        if switch && selected.as_deref() != Some(best_id.as_str()) {
            let name = upstreams.get(&best_id).map(|u| u.name.clone()).unwrap_or_default();
            match self.select_inner(&best_id, Some((started, revision))).await {
                Ok(()) => {
                    self.logs.push(format!("[smart] switched to {name} ({best_ms} ms)"));
                    self.set_health("ok", Some(best_ms), None);
                }
                Err(e) => self.logs.push(format!("[smart] {e}")),
            }
            *fails = 0;
        }
    }

    pub async fn set_settings(&self, new: Settings) -> Result<(), String> {
        self.set_settings_at(new, None).await
    }

    pub async fn set_settings_at(&self, mut new: Settings, revision: Option<u64>) -> Result<(), String> {
        new.test_url = normalize_test_url(&new.test_url)?.to_owned();
        if new.allow_lan && !hub::valid_lan_password(&new.lan_password) {
            return Err("LAN proxy access requires a password of 12–255 printable ASCII characters".into());
        }
        if new.listen_port < 1024 {
            new.listen_port = 7890;
        }
        let mut autostart_err = None;
        let restart = {
            let mut g = self.inner.lock().await;
            if revision.is_some_and(|v| v != self.revision.load(Relaxed)) {
                return Err("Settings changed. Review the current values and retry.".into());
            }
            let old = g.state.settings.clone();
            let mut autostart_exe = None;
            if old.autostart != new.autostart {
                let exe = std::env::current_exe().map_err(|e| e.to_string())?;
                match sys::set_autostart(new.autostart, &exe, self.admin) {
                    Ok(()) => autostart_exe = Some(exe),
                    Err(e) => {
                        new.autostart = old.autostart;
                        autostart_err = Some(format!("Autostart: {e}"));
                    }
                }
            }
            let mut state = g.state.clone();
            state.settings = new.clone();
            if let Err(error) = self.commit_state(&mut g, state) {
                if let Some(exe) = autostart_exe {
                    if let Err(rollback) = sys::set_autostart(old.autostart, &exe, self.admin) {
                        return Err(format!("{error}\nCould not restore the previous autostart setting: {rollback}"));
                    }
                }
                return Err(error);
            }
            if autostart_exe.is_some() {
                self.logs.push(format!(
                    "[hub] autostart {}",
                    if !new.autostart { "off" } else if self.admin { "on (elevated task, TUN works at logon)" } else { "on" }
                ));
            }
            self.close_to_tray.store(new.close_to_tray, Relaxed);
            self.stats.set_verbose(new.verbose_log);
            // What changed, for the log (a frequent first question when something broke).
            if let (Ok(Value::Object(a)), Ok(Value::Object(b))) = (serde_json::to_value(&old), serde_json::to_value(&new)) {
                let changed: Vec<String> = b
                    .iter()
                    .filter(|(k, v)| a.get(*k) != Some(*v))
                    .map(|(k, v)| match k.as_str() {
                        "apps" => format!("{k} → {} apps", v.as_array().map_or(0, |x| x.len())),
                        "lan_password" => "LAN proxy password changed".into(),
                        _ => format!("{k}: {} → {v}", a.get(k).cloned().unwrap_or(Value::Null)),
                    })
                    .collect();
                if !changed.is_empty() {
                    self.logs.push(format!("[settings] {}", changed.join(", ")));
                }
            }
            let inner = &mut *g;
            if let Some(s) = &inner.session {
                s.hub.update(routing_for(&inner.state, s));
            }
            inner.session.is_some()
                && (old.mode != new.mode
                    || old.listen_port != new.listen_port
                    || old.direct_dns != new.direct_dns
                    || old.dns_leak_protection != new.dns_leak_protection
                    || old.allow_lan != new.allow_lan
                    || (new.allow_lan && old.lan_password != new.lan_password)
                    || old.kill_switch != new.kill_switch
                    // The TUN helper sets the rules for it when the tunnel comes up.
                    || (cfg!(target_os = "linux") && old.tailscale_bypass != new.tailscale_bypass))
        };
        // Android must rebuild its VPN interface through VpnService.
        if restart && !cfg!(target_os = "android") {
            self.drop_session().await;
            self.connect().await?;
        }
        match autostart_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    // ------------------------------------------------------------ session

    async fn spawn_engine(&self, kind: EngineKind, slots: &mut Vec<Slot>, failures: &mut HashMap<String, String>) -> Result<EngineProcess, String> {
        let exe = engines::find(kind).ok_or_else(|| {
            format!("{} not found: put {} into the engines folder ({})", kind.label(), kind.exe_name(), if cfg!(windows) { "scripts\\get-engines.ps1" } else { "scripts/get-engines-linux.sh" })
        })?;
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let name = format!("{}-{}-{}", kind.slug(), std::process::id(), NEXT.fetch_add(1, Relaxed));
        let started = Instant::now();
        loop {
            let cfg = engines::compile(kind, slots)?;
            let path = self.write_config(&name, &cfg)?;
            let result = async {
                let mut p = EngineProcess::spawn(kind, &exe, &path, self.logs.clone()).await?;
                let ports: Vec<u16> = slots.iter().map(|(_, port)| *port).collect();
                if let Err(e) = p.wait_ports(&ports, Duration::from_secs(8)).await {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    let msg = self.engine_error(e, kind.label());
                    p.stop().await;
                    return Err(msg);
                }
                Ok(p)
            }.await;
            let rejected = if result.is_err() && slots.len() > 1 && started.elapsed() < Duration::from_secs(10) {
                process::rejected_slot(kind, &exe, &path, &cfg).await.filter(|&i| i < slots.len())
            } else { None };
            let _ = std::fs::remove_file(path);
            let Some(index) = rejected else { return result };
            let (node, _) = slots.remove(index);
            failures.insert(node.id, format!("{} rejected this profile; check its protocol and credentials", kind.label()));
            self.logs.warn(format!("[hub] {} rejected '{}'; retrying the other nodes", kind.label(), node.name));
        }
    }

    /// Start one process per engine with one SOCKS inbound per node.
    async fn start_engines(&self, nodes: &[Node], failures: &mut HashMap<String, String>) -> Result<(Vec<EngineProcess>, HashMap<String, Upstream>), String> {
        let mut plan: Vec<(Node, EngineKind)> = Vec::new();
        let mut first_error = None;
        for n in nodes {
            match n.effective_engine() {
                Ok(EngineKind::Xray) => {
                    if let Some(reason) = engines::xray::incompatibility(n) {
                        failures.insert(n.id.clone(), reason.into());
                        let error = format!("'{}' skipped: {reason}", n.name);
                        self.logs.warn(format!("[hub] {error}"));
                        first_error.get_or_insert(error);
                        continue;
                    }
                    plan.push((n.clone(), EngineKind::Xray));
                }
                Ok(k) => plan.push((n.clone(), k)),
                Err(e) => {
                    self.logs.push(format!("[hub] '{}' skipped: {e}", n.name));
                    failures.insert(n.id.clone(), e);
                }
            }
        }
        if plan.is_empty() {
            return Err(first_error.unwrap_or_else(|| "No node is supported by the available engines".into()));
        }
        let ports = process::alloc_ports(plan.len())?;
        let mut groups: HashMap<EngineKind, Vec<Slot>> = HashMap::new();
        let mut upstreams = HashMap::new();
        for ((n, k), port) in plan.into_iter().zip(ports) {
            groups.entry(k).or_default().push((n, port));
        }
        let mut procs = Vec::new();
        let mut errors = Vec::new();
        for (kind, mut slots) in groups {
            match self.spawn_engine(kind, &mut slots, failures).await {
                Ok(p) => {
                    for (n, port) in slots {
                        upstreams.insert(n.id.clone(), Upstream { port, name: n.name.clone(), engine: kind, udp: n.protocol.udp() });
                    }
                    procs.push(p);
                }
                Err(e) => {
                    // Keep going with the other engine; its nodes stay usable.
                    for (n, _) in &slots {
                        failures.insert(n.id.clone(), format!("{} could not start; see the engine log", kind.label()));
                    }
                    self.logs.push(format!("[hub] {e}"));
                    errors.push(e);
                }
            }
        }
        if procs.is_empty() {
            return Err(errors.join("\n"));
        }
        Ok((procs, upstreams))
    }

    /// Current connect step, without taking the controller lock.
    pub fn progress(&self) -> Progress {
        self.progress.lock().unwrap().clone()
    }

    fn step(&self, step: &'static str, detail: Option<String>) {
        let mut p = self.progress.lock().unwrap();
        if p.step.is_none() {
            p.since_ms = now_ms();
        }
        p.step = Some(step);
        p.detail = detail;
    }

    fn set_health(&self, state: &'static str, ms: Option<u32>, error: Option<String>) {
        *self.health.lock().unwrap() = Health { state, error, checked_ms: now_ms(), ms };
    }

    /// One node through its engine, with a hard limit and one retry.
    async fn probe_node(port: u16, url: &str) -> Result<(u32, Option<u32>), String> {
        let mut last = String::new();
        for _ in 0..2 {
            match tokio::time::timeout(Duration::from_secs(6), hub::url_probe(port, url)).await {
                Ok(Ok(r)) => return Ok(r),
                Ok(Err(e)) => last = e,
                Err(_) => last = "no answer within 6 s".into(),
            }
        }
        Err(last)
    }

    /// Before the system is switched over (system proxy / TUN): does the selected node
    /// actually carry traffic? If not, and Smart Connect is on, take the fastest node that
    /// answers. Otherwise refuse: a "connected" VPN through a dead server only misleads.
    /// Errors start with a tag the UI recognises: `[node-down] name :: detail` or `[no-node]`.
    async fn check_before_switch(&self, st: &mut State, latency: &mut HashMap<String, Latency>, s: &Session, failures: &HashMap<String, String>) -> Result<(), String> {
        let url = st.settings.test_url.clone();
        if !probe_url_ok(&url) {
            self.logs.push("[check] skipped: the latency test URL is not http:// or https://");
            return Ok(());
        }
        let selected = st.selected.clone().unwrap_or_default();
        let name = st.nodes.iter().find(|n| n.id == selected).map(|n| n.name.clone()).unwrap_or_else(|| selected.clone());
        self.step("check", Some(name.clone()));
        let first = match s.upstreams.get(&selected) {
            Some(u) => Self::probe_node(u.port, &url).await,
            None => Err(failures.get(&selected).cloned().unwrap_or_else(|| "its engine did not start".into())),
        };
        let now = now_ms();
        let record = |latency: &mut HashMap<String, Latency>, id: &str, r: &Result<(u32, Option<u32>), String>| {
            let l = match r {
                Ok((ms, rtt)) => Latency { ms: Some(*ms), rtt: *rtt, error: None, at_ms: now },
                Err(e) => Latency { ms: None, rtt: None, error: Some(e.clone()), at_ms: now },
            };
            latency.insert(id.to_string(), l);
        };
        record(latency, &selected, &first);
        let err = match first {
            Ok((ms, _)) => {
                self.logs.push(format!("[check] {name} answers ({ms} ms)"));
                self.set_health("ok", Some(ms), None);
                return Ok(());
            }
            Err(e) => e,
        };
        self.logs.push(format!("[check] {name} is not responding: {err}"));
        if !self.smart_enabled(&st.settings) {
            return Err(format!("[node-down] {name} :: {err}"));
        }
        self.step("check", Some("*".into()));
        let mut set = JoinSet::new();
        for (id, u) in &s.upstreams {
            if *id == selected {
                continue;
            }
            let (id, port, url) = (id.clone(), u.port, url.clone());
            set.spawn(async move { (id, Self::probe_node(port, &url).await) });
        }
        let mut best: Option<(String, u32)> = None;
        while let Some(r) = set.join_next().await {
            let Ok((id, r)) = r else { continue };
            record(latency, &id, &r);
            if let Ok((ms, _)) = r {
                if best.as_ref().map_or(true, |(_, b)| ms < *b) {
                    best = Some((id, ms));
                }
            }
        }
        let Some((id, ms)) = best else {
            return Err(format!("[no-node] {name} :: {err}"));
        };
        let new_name = s.upstreams.get(&id).map(|u| u.name.clone()).unwrap_or_default();
        let mut updated = st.clone();
        updated.selected = Some(id);
        self.save(&updated)?;
        *st = updated;
        s.hub.update(routing_for(st, s));
        self.logs.push(format!("[smart] {name} is not responding — switched to {new_name} ({ms} ms)"));
        self.set_health("ok", Some(ms), None);
        Ok(())
    }

    pub async fn connect(&self) -> Result<(), String> {
        let started = Instant::now();
        let r = self.connect_inner().await;
        match &r {
            Ok(()) => self.logs.push(format!("[hub] ready in {} ms", started.elapsed().as_millis())),
            Err(e) => self.logs.error(format!("[hub] connect failed after {} ms: {e}", started.elapsed().as_millis())),
        }
        r
    }

    async fn connect_inner(&self) -> Result<(), String> {
        let mut g = self.inner.lock().await;
        self.connect_locked(&mut g).await
    }

    async fn connect_locked(&self, g: &mut Inner) -> Result<(), String> {
        let result = self.start_session(g).await;
        #[cfg(target_os = "linux")]
        if result.is_err() && self.kill_armed.load(Relaxed) && g.session.is_none() {
            // Failure before helper startup must also remove preflight exceptions.
            if let Err(e) = crate::linux_tun::prepare_bypass(&[]).await {
                self.logs.error(format!("[killswitch] could not clear server exceptions: {e}"));
            }
        }
        result
    }

    async fn start_session(&self, g: &mut Inner) -> Result<(), String> {
        let _done = ProgressDone(self);
        self.step("prepare", None);
        #[cfg(windows)]
        if sys::is_admin() {
            sys::trusted_install_dir()?;
        }
        self.check_session(g).await;
        if g.session.is_some() {
            return Ok(());
        }
        if g.state.nodes.is_empty() {
            return Err("Add a node or a subscription first".into());
        }
        fix_selection(&mut g.state);
        let mut settings = g.state.settings.clone();
        if cfg!(target_os = "android") {
            // Android has no system proxy to set.
            if settings.mode == Mode::SystemProxy {
                settings.mode = Mode::Tun;
            }
        }
        let tun = settings.mode == Mode::Tun;
        if tun && !cfg!(feature = "native-tun") {
            return Err("TUN mode requires a build with native-tun enabled".into());
        }
        #[cfg(target_os = "linux")]
        if sys::is_admin() {
            return Err("Run Mosaic as a regular user on Linux and grant network privileges only to the installed TUN helper".into());
        }
        #[cfg(target_os = "linux")]
        if tun {
            // Check administrator-installed executables before changing routes.
            let exe = crate::linux_tun::helper_binary()?;
            if !sys::is_admin() && !crate::linux::has_caps(&exe) {
                self.logs.push("[hub] asking for permission to create the TUN interface (one-time)…");
                tokio::task::spawn_blocking(move || crate::linux::grant_tun(&exe))
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|e| format!("TUN: {e}"))?;
            }
        }
        if tun && !self.admin {
            return Err("TUN mode requires running Mosaic as administrator".into());
        }
        self.logs.push("[hub] connecting…");
        // Only Linux has the rules that send Tailscale's own UDP around the tunnel.
        #[cfg(target_os = "linux")]
        let tailscale = format!(" · Tailscale bypass {}", on_off(settings.tailscale_bypass));
        #[cfg(not(target_os = "linux"))]
        let tailscale = "";
        {
            let st = &g.state;
            let node = st.selected.as_ref().and_then(|id| st.nodes.iter().find(|n| &n.id == id)).map(|n| n.name.clone()).unwrap_or_else(|| "none".into());
            let ks = if !settings.kill_switch {
                "off"
            } else if cfg!(target_os = "android") {
                "Android system setting"
            } else if tun {
                "on"
            } else {
                "on in settings, not used outside TUN"
            };
            self.logs.push(format!(
                "[hub] session: mode {:?} · node {node} · kill switch {ks} · WebRTC protection {} · DNS leak protection {} · \
                 block QUIC {} · LAN {} · final → {} · direct DNS {} · remote DNS {} · rules {} on{} · verbose log{}{tailscale}",
                settings.mode,
                on_off(settings.webrtc_protection),
                on_off(settings.dns_leak_protection),
                on_off(settings.block_quic),
                on_off(settings.allow_lan),
                settings.final_target,
                settings.direct_dns,
                settings.remote_dns,
                st.rules.iter().filter(|r| r.enabled).count(),
                if self.manual_only { String::new() } else { format!(" · smart connect {}", on_off(settings.smart_connect)) },
                on_off(settings.verbose_log),
            ));
        }
        // Linux: a blocking interface from an earlier session (the kill switch, or Mosaic was
        // killed) is taken over only by Mosaic's own TUN; anything else must remove it first,
        // or it keeps swallowing traffic that should go direct.
        #[cfg(target_os = "linux")]
        if !tun && self.kill_armed.load(Relaxed) {
            self.logs.push("[killswitch] removing the blocking 'Mosaic' interface left from an earlier session (this connection does not use Mosaic's TUN stack)");
            self.release_kill_switch_os()?;
        }
        // Linux, kill switch in force: the old interface still takes all traffic, so Mosaic's
        // own lookups and connections must go around it from the start.
        #[cfg(target_os = "linux")]
        if tun && self.kill_armed.load(Relaxed) {
            crate::linux_tun::refresh_held_guard().await?;
            if let Some((phys, _)) = crate::linux_tun::physical_default_route() {
                crate::net::set_bypass_device(&phys);
                crate::net::set_bypass_interface(crate::linux_tun::ifindex(&phys).unwrap_or(1));
            }
        }
        let nodes = g.state.nodes.clone();
        // Android always, Linux in TUN: engines get IP addresses (resolved here, before the TUN
        // is up) — Go cannot use Android's DNS, and on Linux the TUN would answer with fake IPs.
        let pin = cfg!(target_os = "android") || (cfg!(target_os = "linux") && tun);
        let engine_nodes = if pin {
            self.step("dns", None);
            tokio::select! {
                nodes = self.pin_servers(nodes.clone(), &settings.direct_dns) => nodes,
                _ = self.cancel_dns.notified() => return Err("Connection cancelled".into()),
            }
        } else { nodes.clone() };
        self.step("engines", None);
        let mut failures = HashMap::new();
        let (engine_procs, upstreams) = self.start_engines(&engine_nodes, &mut failures).await?;
        let mut server_ips: Vec<std::net::IpAddr> = engine_nodes.iter().filter(|n| upstreams.contains_key(&n.id)).filter_map(|n| n.server.parse().ok()).collect();
        server_ips.push(resolver::parse_dns_server(&settings.direct_dns, "8.8.8.8:53").ip());
        server_ips.sort();
        server_ips.dedup();
        #[cfg(target_os = "linux")]
        if tun && self.kill_armed.load(Relaxed) {
            let dns = resolver::parse_dns_server(&settings.direct_dns, "8.8.8.8:53").ip();
            let bypass: Vec<_> = server_ips.iter().copied().filter(|ip| *ip != dns).collect();
            crate::linux_tun::prepare_bypass(&bypass).await?;
        }
        // In TUN modes the OS resolver would answer with fake IPs: use plain DNS.
        let resolver = Arc::new(if tun { Resolver::udp_from_setting(&settings.direct_dns) } else { Resolver::system() });
        let geo = self.load_geo(&g.state.rules);
        let draft = Session {
            hub: match Hub::start(
                settings.listen_port,
                settings.allow_lan.then_some(settings.lan_password.as_str()),
                Routing::basic(Vec::new(), "block"),
                self.stats.clone(),
                self.logs.clone(),
            )
            .await
            {
                Ok(h) => h,
                Err(e) => {
                    for p in engine_procs {
                        p.stop().await;
                    }
                    return Err(e);
                }
            },
            engines: engine_procs,
            dns_verified: false,
            #[cfg(feature = "native-tun")]
            native: None,
            upstreams,
            mode: settings.mode,
            lan: settings.allow_lan,
            system_proxy: false,
            started_ms: now_ms(),
            #[cfg(feature = "native-tun")]
            server_ips,
            geo,
            resolver,
            remote_cache: Arc::new(DnsCache::default()),
            logs: self.logs.clone(),
            #[cfg(windows)]
            dns_guard: None,
        };
        let mut s = draft;
        s.hub.update(routing_for(&g.state, &s));
        // The node is checked through its engine while the system is still untouched:
        // a dead node costs the user nothing, not even a moment without internet.
        {
            let inner = &mut *g;
            if let Err(e) = self.check_before_switch(&mut inner.state, &mut inner.latency, &s, &failures).await {
                self.teardown(s).await;
                return Err(e);
            }
        }
        self.step("route", None);
        let res: Result<(), String> = match settings.mode {
            Mode::SystemProxy => match sys::set_system_proxy(settings.listen_port) {
                Ok(true) => {
                    s.system_proxy = true;
                    // The proxy backup doubles as a durable recovery marker.
                    g.state.proxy_dirty = false;
                    self.save(&g.state).map(|()| {
                        self.logs.push(format!("[hub] system proxy → 127.0.0.1:{}", settings.listen_port));
                    })
                }
                Ok(false) => {
                    self.logs.push(format!(
                        "[hub] the system proxy is not set automatically on this OS; use 127.0.0.1:{}",
                        settings.listen_port
                    ));
                    Ok(())
                }
                Err(e) => Err(format!("Could not enable the system proxy: {e}")),
            },
            Mode::Proxy => {
                let host = if settings.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
                self.logs.push(format!(
                    "[hub] proxy mode: set SOCKS5 or HTTP proxy {host}:{} in your apps",
                    settings.listen_port
                ));
                Ok(())
            }
            Mode::Tun => self.start_native(&mut s, &nodes, settings.kill_switch && kill_switch_supported(&settings), settings.tailscale_bypass && cfg!(target_os = "linux")).await,
        };
        if let Err(e) = res {
            self.teardown(s).await;
            return Err(e);
        }
        // Linux, own TUN: check the routing table itself — the helper may have hit something
        // (another VPN, IPv6 disabled on the interface) and the browser would quietly go around.
        #[cfg(target_os = "linux")]
        if tun {
            let c = crate::linux_tun::route_check();
            self.logs.push(format!("[tun] routes: {}", c.summary()));
            if let Some(e) = c.leak() {
                self.logs.error(format!("[tun] {e}"));
                for l in crate::linux_tun::ip_snapshot() {
                    self.logs.push(format!("[tun] {l}"));
                }
                self.teardown(s).await;
                return Err(format!("TUN: {e}.\n\nNot connected, so that traffic does not leak. The routing table is in the log."));
            }
            if settings.kill_switch && !crate::linux_tun::guard_routes().is_complete() {
                self.teardown(s).await;
                return Err("TUN: the IPv4/IPv6 fallback routes for the kill switch are incomplete".into());
            }
        }
        #[cfg(any(windows, target_os = "linux"))]
        if tun {
            if let Err(e) = check_public_routes().await {
                self.teardown(s).await;
                return Err(e);
            }
        }
        // Refresh an existing WFP block with the replacement interface before probing DNS.
        let rearmed = cfg!(windows) && tun && settings.kill_switch && self.kill_armed.load(Relaxed);
        if rearmed {
            if let Err(e) = self.arm_kill_switch() {
                self.teardown(s).await;
                return Err(e);
            }
        }
        // DNS leak protection is fail-closed: if it cannot be put in place, or the system's
        // DNS does not go through the tunnel with it, there is no connection — a VPN that
        // silently leaks DNS is worse than one that refuses to connect.
        if tun && settings.dns_leak_protection && !cfg!(target_os = "android") {
            self.step("dns", None);
            let checked = match self.protect_dns(&mut s) {
                Ok(()) => self.check_tunnel_dns().await,
                Err(e) => Err(e),
            };
            if let Err(e) = checked {
                self.teardown(s).await;
                return Err(format!(
                    "{e}\n\nNot connected, so that DNS does not leak. To connect without this protection, turn off \
                     “DNS leak protection” in Settings → TUN (not recommended)."
                ));
            }
            s.dns_verified = true;
        }
        // Kill switch: fail-closed like DNS protection — if it cannot be put in place, no connection.
        if settings.kill_switch && kill_switch_supported(&settings) {
            if !rearmed {
                if let Err(e) = self.arm_kill_switch() {
                    self.teardown(s).await;
                    return Err(format!("{e}\n\nNot connected: the kill switch could not be enabled. Turn it off in Settings → TUN to connect without it."));
                }
            }
        } else if self.kill_armed.load(Relaxed) {
            // Turned off (or no longer applicable). Windows: remove the filters. Linux: the new
            // helper runs without "ks" and owns the interface now — only the marker goes.
            #[cfg(windows)]
            if let Err(e) = self.release_kill_switch_os() {
                self.teardown(s).await;
                return Err(e);
            }
            #[cfg(not(windows))]
            {
                self.logs.push("[killswitch] off");
                self.set_kill_flag(false);
            }
        }
        self.stats.clear_closed();
        self.logs.push(match (tun, settings.webrtc_protection) {
            (true, true) => "[webrtc] protection on: STUN requests that rules send direct go through the node",
            (true, false) => "[webrtc] protection off: WebRTC in browsers can reveal the real IP",
            (false, true) => {
                "[webrtc] protection is on, but works only in TUN mode: with a proxy, browsers send WebRTC (UDP) directly, past Mosaic"
            }
            (false, false) => "[webrtc] protection off (and it works only in TUN mode)",
        });
        if settings.kill_switch && !tun && !cfg!(target_os = "android") {
            self.logs.warn("[killswitch] not active: it works only in TUN mode");
        }
        self.logs.push("[hub] connected");
        g.session = Some(s);
        Ok(())
    }

    fn set_kill_flag(&self, on: bool) {
        self.kill_armed.store(on, Relaxed);
        let path = self.dir.join(KILL_FLAG);
        if on {
            if let Err(e) = store::write_private(&path, now_ms().to_string().as_bytes()) {
                self.logs.error(format!("[killswitch] could not save the marker: {e}"));
            }
        } else {
            let _ = std::fs::remove_file(&path);
        }
    }

    /// Put the kill switch in force for the session that is coming up.
    fn arm_kill_switch(&self) -> Result<(), String> {
        #[cfg(windows)]
        {
            let mut apps: Vec<PathBuf> = EngineKind::ALL.iter().filter_map(|k| engines::find(*k)).collect();
            if let Ok(exe) = std::env::current_exe() {
                apps.push(exe);
            }
            let idx = crate::wfp::interface_index("Mosaic").map_err(|e| format!("Kill switch: {e}"))?;
            crate::wfp::killswitch_install(Some(idx), &apps).map_err(|e| format!("Kill switch: {e}"))?;
        }
        // Linux: the helper was started with "ks" and keeps the interface if Mosaic dies.
        if !self.kill_armed.load(Relaxed) {
            self.logs.push("[killswitch] on: if the tunnel goes down unexpectedly, traffic is blocked");
        }
        self.set_kill_flag(true);
        Ok(())
    }

    /// Lift the block: filters (Windows) or the held interface (Linux) go away.
    fn release_kill_switch_os(&self) -> Result<(), String> {
        #[cfg(windows)]
        if let Err(e) = crate::wfp::killswitch_remove() {
            return Err(format!("Could not remove kill switch filters: {e}"));
        }
        #[cfg(target_os = "linux")]
        if std::path::Path::new("/sys/class/net/Mosaic").exists() || crate::linux_tun::guard_routes().any() {
            let res = crate::linux_tun::helper_binary().and_then(|exe| {
                let out = std::process::Command::new(&exe).arg(crate::linux_tun::CLEAN_ARG).output().map_err(|e| e.to_string())?;
                if out.status.success() {
                    Ok(())
                } else {
                    Err(String::from_utf8_lossy(&out.stdout).trim().trim_start_matches("error: ").to_string())
                }
            });
            res.map_err(|e| format!("Could not remove kill switch routes: {e}"))?;
            crate::net::set_bypass_interface(0);
            crate::net::set_bypass_device("");
        }
        if self.kill_armed.load(Relaxed) {
            self.logs.push("[killswitch] off: traffic is no longer blocked");
        }
        self.set_kill_flag(false);
        Ok(())
    }

    /// The user lifts the block while not connected ("Unblock the internet").
    pub async fn release_kill_switch(&self) -> Result<(), String> {
        let g = self.inner.lock().await;
        if g.session.is_some() {
            return Err("Mosaic is connected — disconnect to turn the kill switch off".into());
        }
        self.release_kill_switch_os()
    }

    /// Block DNS that bypasses the tunnel (Windows WFP).
    #[cfg(windows)]
    fn protect_dns(&self, s: &mut Session) -> Result<(), String> {
        let mut apps: Vec<PathBuf> = EngineKind::ALL.iter().filter_map(|k| engines::find(*k)).collect();
        if let Ok(exe) = std::env::current_exe() {
            apps.push(exe);
        }
        let idx = crate::wfp::interface_index("Mosaic").map_err(|e| format!("DNS leak protection could not be enabled: {e}"))?;
        let g = crate::wfp::DnsGuard::install(Some(idx), &apps).map_err(|e| format!("DNS leak protection could not be enabled: {e}"))?;
        s.dns_guard = Some(g);
        self.logs.push("[hub] DNS leak protection on: DNS outside the tunnel is blocked");
        Ok(())
    }

    #[cfg(not(windows))]
    fn protect_dns(&self, _s: &mut Session) -> Result<(), String> {
        Ok(())
    }

    /// Verify that the desktop system resolver gets only fake IPs for a fresh hostname.
    #[cfg(any(windows, target_os = "linux"))]
    async fn check_tunnel_dns(&self) -> Result<(), String> {
        let name = format!("mosaic-dns-check-{}.example.com", now_ms());
        let mut last = String::new();
        for _ in 0..4 {
            match tokio::time::timeout(Duration::from_secs(4), tokio::net::lookup_host((name.as_str(), 80))).await {
                Ok(Ok(addrs)) => {
                    let ips: Vec<std::net::IpAddr> = addrs.map(|a| a.ip()).collect();
                    let fake = |ip: &std::net::IpAddr| matches!(ip, std::net::IpAddr::V4(v4) if (u32::from(*v4) & 0xFFFE_0000) == 0xC612_0000);
                    if !ips.is_empty() && ips.iter().all(fake) {
                        self.logs.push("[hub] DNS check passed: system DNS goes through the tunnel");
                        return Ok(());
                    }
                    if let Some(ip) = ips.first() {
                        return Err(format!("DNS check failed: the system DNS answered from outside the tunnel ({ip}) — DNS would leak."));
                    }
                    last = "empty answer".into();
                }
                Ok(Err(e)) => last = e.to_string(),
                Err(_) => last = "no answer within 4 s".into(),
            }
            tokio::time::sleep(Duration::from_millis(700)).await;
        }
        #[cfg(windows)]
        {
            self.log_dns_setup();
            if let Some(hint) = nrpt_override() {
                return Err(format!("DNS check failed: {hint}"));
            }
        }
        Err(format!("DNS check failed: names cannot be resolved in TUN mode ({last})."))
    }

    /// For the logs when the DNS check fails: interface order and DNS servers as Windows sees them.
    #[cfg(windows)]
    fn log_dns_setup(&self) {
        use std::os::windows::process::CommandExt;
        let script = "Get-NetIPInterface -AddressFamily IPv4 | Sort-Object InterfaceMetric | Select-Object -First 6 InterfaceAlias,InterfaceMetric,ConnectionState | Format-Table -AutoSize | Out-String -Width 200; \
                      Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | Format-Table InterfaceAlias,ServerAddresses -AutoSize | Out-String -Width 200; \
                      Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 0.0.0.0/0 | Format-Table InterfaceAlias,NextHop,RouteMetric -AutoSize | Out-String -Width 200; \
                      Get-DnsClientNrptPolicy | Format-Table Namespace,NameServers -AutoSize | Out-String -Width 200";
        if let Ok(out) = crate::sys::powershell()
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .creation_flags(0x0800_0000)
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines().filter(|l| !l.trim().is_empty()) {
                self.logs.push(format!("[dns-check] {line}"));
            }
        }
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    async fn check_tunnel_dns(&self) -> Result<(), String> {
        Ok(())
    }

    #[cfg(feature = "native-tun")]
    async fn start_native(&self, s: &mut Session, nodes: &[Node], st_kill_switch: bool, tailscale_bypass: bool) -> Result<(), String> {
        let params = crate::tun_native::NativeParams {
            server_domains: server_domains(nodes),
            // Linux: the engines got their servers as IPs (pinned); the direct DNS server is not
            // bypassed — the hub's own sockets are bound to the physical interface anyway, and
            // apps must not reach it around the tunnel.
            server_ips: if cfg!(target_os = "linux") {
                let dns = s.resolver.server().map(|a| a.ip());
                s.server_ips.iter().copied().filter(|ip| Some(*ip) != dns).collect()
            } else {
                nodes.iter().filter_map(|n| n.server.parse().ok()).collect()
            },
            resolver: s.resolver.clone(),
            fd: self.tun_fd.lock().unwrap().take(),
            #[cfg(target_os = "linux")]
            helper: Some(crate::linux_tun::helper_binary()?),
            #[cfg(not(target_os = "linux"))]
            helper: None,
            kill_switch: st_kill_switch,
            tailscale_bypass,
            routing: s.hub.shared(),
            stats: self.stats.clone(),
            logs: self.logs.clone(),
        };
        let t = crate::tun_native::NativeTun::start(params).await?;
        s.native = Some(t);
        Ok(())
    }

    #[cfg(not(feature = "native-tun"))]
    async fn start_native(&self, _s: &mut Session, _nodes: &[Node], _kill_switch: bool, _tailscale_bypass: bool) -> Result<(), String> {
        Err("This build has no native TUN stack".into())
    }

    async fn check_session(&self, g: &mut Inner) {
        if let Some(s) = g.session.as_mut() {
            let mut failed = Vec::new();
            s.engines.retain_mut(|p| {
                if let Some(status) = p.exited() {
                    self.logs.error(format!("[hub] {} exited ({status})", p.kind.label()));
                    failed.push(p.kind);
                    false
                } else { true }
            });
            if !failed.is_empty() {
                self.revision.fetch_add(1, Relaxed);
                // Keep the tunnel up: missing upstreams are blocked by Routing::via.
                s.upstreams.retain(|_, u| !failed.contains(&u.engine));
                s.hub.update(routing_for(&g.state, s));
                if g.state.selected.as_ref().is_some_and(|id| !s.upstreams.contains_key(id)) {
                    self.set_health("degraded", None, Some("Engine exited; reconnect to restart it".into()));
                    self.smart_kick.store(true, Relaxed);
                }
            }
        }
        if let Some(error) = g.session.as_ref().and_then(Session::tun_failure) {
            self.logs.error(format!("[tun] {error}"));
            if let Some(session) = g.session.take() {
                self.teardown(session).await;
            }
            self.set_health("unknown", None, Some(error));
            self.route_health.lock().unwrap().clear();
        }
    }

    async fn teardown(&self, s: Session) {
        self.cancel_site_check();
        #[cfg(feature = "native-tun")]
        let native = s.native;
        let hub = s.hub;
        let engines = s.engines;
        let system_proxy = s.system_proxy;
        #[cfg(windows)]
        let dns_guard = s.dns_guard;
        hub.stop().await;
        if system_proxy {
            if let Err(e) = sys::unset_system_proxy() {
                self.logs.push(format!("[hub] could not disable the system proxy: {e}"));
            }
        }
        #[cfg(feature = "native-tun")]
        if let Some(t) = native {
            // With the kill switch in force the interface stays and keeps taking the traffic.
            t.stop(self.kill_armed.load(Relaxed)).await;
        }
        for p in engines {
            p.stop().await;
        }
        // Filters go last so DNS stays inside the tunnel until it is gone.
        #[cfg(windows)]
        drop(dns_guard);
    }

    pub fn cancel_pending_dns(&self) {
        self.cancel_dns.notify_waiters();
    }

    pub fn cancel_site_check(&self) {
        self.cancel_site_check.notify_waiters();
    }

    /// Only existing engine ports are eligible. Never change selection, start a
    /// temporary engine, resolve the site locally or sample Smart Connect latency.
    pub async fn check_site(&self, request: crate::site_check::Request) -> Result<crate::site_check::Report, String> {
        use crate::site_check::{domain, probe, Report};
        let _guard = self.site_check.try_lock().map_err(|_| "busy")?;
        let cancelled = self.cancel_site_check.notified();
        let host = domain(&request.host).ok_or("invalid")?;
        if !(1..=2).contains(&request.nodes.len()) || request.nodes.first() == request.nodes.get(1) {
            return Err("invalid".into());
        }
        let routing = {
            let g = self.inner.try_lock().map_err(|_| "busy")?;
            let s = g.session.as_ref().filter(|s| s.started_ms == request.since_ms).ok_or("disconnected")?;
            hub::current(&s.hub.shared())
        };
        let route = routing.preview(&host, 443, None);
        let dns = request.dns.then_some(routing.remote_dns);
        let port = |id: &String| routing.upstreams.get(id).map(|u| u.port);
        let results = tokio::select! {
            biased;
            _ = cancelled => return Err("cancelled".into()),
            results = async {
                let first = probe(port(&request.nodes[0]), &host, dns);
                if let Some(other) = request.nodes.get(1) {
                    let (a, b) = tokio::join!(first, probe(port(other), &host, dns));
                    vec![a, b]
                } else {
                    vec![first.await]
                }
            } => results,
        };
        Ok(Report { host, route, results })
    }

    /// The user disconnects (or quits): the kill switch is lifted as well.
    pub async fn disconnect(&self) {
        self.cancel_pending_dns();
        let mut g = self.inner.lock().await;
        let armed = self.kill_armed.swap(false, Relaxed);
        self.drop_session_locked(&mut g).await;
        if armed {
            self.kill_armed.store(true, Relaxed);
            if let Err(e) = self.release_kill_switch_os() {
                self.logs.error(format!("[killswitch] {e}"));
            }
        }
    }

    /// End the session for a reconnect while preserving the current kill switch.
    async fn drop_session(&self) {
        let mut g = self.inner.lock().await;
        self.drop_session_locked(&mut g).await;
    }

    async fn drop_session_locked(&self, g: &mut Inner) {
        if let Some(s) = g.session.take() {
            self.teardown(s).await;
            self.logs.push("[hub] disconnected");
        }
        self.set_health("unknown", None, None);
        self.route_health.lock().unwrap().clear();
        if g.state.proxy_dirty && !sys::proxy_pending() && sys::unset_system_proxy().is_ok() {
            g.state.proxy_dirty = false;
            let _ = self.save(&g.state);
        }
    }

    pub async fn is_connected(&self) -> bool {
        let mut g = self.inner.lock().await;
        self.check_session(&mut g).await;
        g.session.is_some()
    }

    // ------------------------------------------------------------ latency

    /// Test every node through its engine. Starts temporary engines if not connected.
    pub async fn test_latency(&self) -> Result<(), String> {
        self.test_nodes(None).await
    }

    /// Test some nodes (`only`) or all. While connected, the running engines are used; nodes
    /// added after connecting are not in them yet, so they get temporary engines of their own —
    /// before, they simply failed with "engine did not start" until Mosaic was restarted.
    pub async fn test_nodes(&self, only: Option<&[String]>) -> Result<(), String> {
        let (all, url, existing, pin_dns) = {
            let g = self.inner.lock().await;
            let pin = cfg!(target_os = "android") || (cfg!(target_os = "linux") && g.state.settings.mode == Mode::Tun);
            (g.state.nodes.clone(), g.state.settings.test_url.clone(), g.session.as_ref().map(|s| s.upstreams.clone()),
                pin.then(|| g.state.settings.direct_dns.clone()))
        };
        let nodes: Vec<Node> = all.into_iter().filter(|n| only.map_or(true, |ids| ids.contains(&n.id))).collect();
        if nodes.is_empty() {
            return Ok(());
        }
        let connected = existing.is_some();
        let mut upstreams = existing.unwrap_or_default();
        let missing: Vec<Node> = nodes.iter().filter(|n| !upstreams.contains_key(&n.id) && n.effective_engine().is_ok()).cloned().collect();
        let mut temp = Vec::new();
        let mut failures = HashMap::new();
        if !missing.is_empty() {
            if connected {
                self.logs.push(format!(
                    "[test] {} node(s) added after connecting are not running yet — testing them with temporary engines",
                    missing.len()
                ));
            }
            let missing = match pin_dns {
                Some(dns) => self.pin_servers(missing, &dns).await,
                None => missing,
            };
            match self.start_engines(&missing, &mut failures).await {
                Ok((p, u)) => {
                    temp = p;
                    upstreams.extend(u);
                }
                Err(e) if connected => self.logs.warn(format!("[test] temporary engines did not start: {e}")),
                Err(e) => return Err(e),
            }
        }
        let mut set = JoinSet::new();
        for n in &nodes {
            if let Some(u) = upstreams.get(&n.id) {
                let (id, port, url) = (n.id.clone(), u.port, url.clone());
                set.spawn(async move {
                    let r = hub::url_probe(port, &url).await;
                    (id, r)
                });
            }
        }
        let mut results: Vec<(String, Result<(u32, Option<u32>), String>)> = Vec::new();
        while let Some(r) = set.join_next().await {
            if let Ok(x) = r {
                results.push(x);
            }
        }
        for p in temp {
            p.stop().await;
        }
        let now = now_ms();
        let mut g = self.inner.lock().await;
        for n in &nodes {
            if !upstreams.contains_key(&n.id) {
                let why = failures.remove(&n.id).or_else(|| n.effective_engine().err()).unwrap_or_else(|| "engine did not start".into());
                g.latency.insert(n.id.clone(), Latency { ms: None, rtt: None, error: Some(why), at_ms: now });
            }
        }
        // A test of a node the rules use (not the active one) also updates its route state:
        // "check again" on Home clears a "down" at once when the node is back.
        let route_updates: Vec<(String, String, String)> = if connected {
            let selected = g.state.selected.clone();
            used_nodes(&g.state)
                .into_iter()
                .filter(|(id, _, _)| Some(id) != selected.as_ref())
                .filter_map(|(id, rules, rest)| {
                    let name = g.state.nodes.iter().find(|n| n.id == id)?.name.clone();
                    Some((id, name, route_what(&rules, rest)))
                })
                .collect()
        } else {
            Vec::new()
        };
        for (id, r) in results {
            if let Some((_, name, what)) = route_updates.iter().find(|(x, _, _)| *x == id) {
                self.route_result(&id, name, what, &r);
            }
            let l = match r {
                Ok((ms, rtt)) => Latency { ms: Some(ms), rtt, error: None, at_ms: now },
                Err(e) => Latency { ms: None, rtt: None, error: Some(e), at_ms: now },
            };
            g.latency.insert(id, l);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires the packaged Linux engines and an isolated MOSAIC_HOME"]
    async fn bundled_engines_isolate_invalid_outbounds() {
        let home = PathBuf::from(std::env::var_os("MOSAIC_HOME").unwrap());
        assert!(!home.exists(), "use a fresh test directory");
        let ctl = Arc::new(Controller::load());
        let initial = ctl.snapshot().await;
        assert_eq!(ctl.desktop_status().unwrap().revision, initial.revision);
        assert!(ctl.desktop_status().unwrap().since.is_none());
        ctl.set_smart(!initial.settings.smart_connect).await.unwrap();
        assert!(ctl.set_settings_at(initial.settings.clone(), Some(initial.revision)).await.is_err());
        assert_ne!(ctl.settings().await.smart_connect, initial.settings.smart_connect);
        assert!(ctl.select_inner("stale", Some((0, initial.revision))).await.is_err());
        let (stop, stopped) = tokio::sync::oneshot::channel();
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), ctl.clone().run_background_until(stopped)).await.unwrap();
        ctl.set_smart(true).await.unwrap();
        assert!(ctl.smart_enabled(&ctl.settings().await));
        let ctl = Arc::try_unwrap(ctl).ok().unwrap().manual_selection_only();
        assert!(!ctl.smart_enabled(&ctl.settings().await));
        assert!(ctl.set_smart(true).await.is_err());
        assert!(ctl.settings().await.smart_connect);
        let ctl = Arc::new(ctl);
        let good = links::parse_link("trojan://demo@203.0.113.8:443?security=tls&sni=example.org").unwrap();
        let bad = links::parse_link("vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.7:443?security=reality&pbk=invalid&sni=example.org").unwrap();
        let socks = links::parse_link("socks://127.0.0.1:1080").unwrap();
        let mut bad_ss = socks.clone();
        bad_ss.id = "bad-ss".into();
        bad_ss.protocol = Protocol::Shadowsocks { method: "2022-blake3-aes-128-gcm".into(), password: "YQ==".into() };
        let mut failures = HashMap::new();
        let (processes, ups) = ctl.start_engines(&[bad, good.clone(), socks.clone(), bad_ss], &mut failures).await.unwrap();
        for p in processes {
            p.stop().await;
        }
        assert_eq!(ups.len(), 2, "{:?}", ctl.logs());
        assert_eq!(failures.len(), 2);
        assert!(ups.contains_key(&good.id) && ups.contains_key(&socks.id));
    }

    #[tokio::test]
    async fn audit_transport_error_is_redacted() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/sub/AUDIT_PATH?token=AUDIT_QUERY", listener.local_addr().unwrap());
        drop(listener);
        let error = fetch(url, "Audit".into()).await.err().unwrap();
        assert!(!error.contains("AUDIT_PATH") && !error.contains("AUDIT_QUERY"), "{error}");
    }

    #[test]
    fn audit_invalid_link_report() {
        let res = links::parse_text("trojan://AUDIT_PASSWORD@example.org:443?type=unknown");
        assert!(res.nodes.is_empty());
        let text = crate::diag::redact(&res.errors[0], &crate::diag::secrets(&State::default()));
        assert!(!text.contains("AUDIT_PASSWORD"), "{text}");
    }

    #[test]
    fn audit_removed_subscription_report() {
        let logs = LogBuf::new(50);
        logs.push("[subs] demo.example: http://demo.example/AUDIT_PATH?token=AUDIT_QUERY: Connection failed");
        let text = crate::diag::redact(&logs.since(0)[0].msg, &crate::diag::secrets(&State::default()));
        assert!(!text.contains("AUDIT_QUERY"), "{text}");
        let old = crate::diag::redact("failed https://example.org/AUDIT_PATH?token=AUDIT_QUERY", &[]);
        assert!(!old.contains("AUDIT_PATH") && !old.contains("AUDIT_QUERY"));
    }

    #[test]
    fn audit_duplicate_subscription_survives_removal() {
        let mut state = State::default();
        let node = links::parse_link("trojan://demo@example.org:443#Demo").unwrap();
        merge_nodes(&mut state, vec![node.clone()], Some("https://a.example/"));
        merge_nodes(&mut state, vec![node], Some("https://b.example/"));
        state.nodes.retain(|n| n.source.as_deref() != Some("https://b.example/"));
        assert_eq!(state.nodes.len(), 1);
    }

    #[tokio::test]
    async fn subscription_fetch_sends_default_agent_when_saved_value_is_blank() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/subscription?token=test-token", listener.local_addr().unwrap());
        let server = async {
            for expected in [DEFAULT_SUBSCRIPTION_USER_AGENT, "CustomAgent/1.0", "BrokenAgent/1.0"] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut headers = Vec::new();
                loop {
                    let mut line = String::new();
                    assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" { break; }
                    headers.push(line);
                }
                assert!(headers.iter().any(|header| {
                    header.split_once(':').is_some_and(|(key, value)| {
                        key.eq_ignore_ascii_case("User-Agent") && value.trim() == expected
                    })
                }));
                let response = if expected == "BrokenAgent/1.0" {
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"
                };
                stream.get_mut().write_all(response.as_bytes()).await.unwrap();
            }
        };
        let requests = async {
            for user_agent in [" \t", "CustomAgent/1.0"] {
                assert_eq!(fetch(url.clone(), user_agent.into()).await.unwrap().body, "body");
            }
            let failure = fetch(url, "BrokenAgent/1.0".into()).await;
            assert_eq!(failure.err().as_deref(), Some("HTTP 502"));
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, requests);
        }).await.unwrap();
    }

    #[test]
    fn latency_test_url_uses_default_for_blank_input_and_keeps_custom_urls() {
        assert_eq!(normalize_test_url(""), Ok(DEFAULT_TEST_URL));
        assert_eq!(normalize_test_url(" \t"), Ok(DEFAULT_TEST_URL));
        for url in ["http://example.test/204", "https://example.test:8443/path"] {
            assert_eq!(normalize_test_url(&format!(" {url} ")), Ok(url));
        }
        assert!(normalize_test_url("socks5://example.test:1080").is_err());
    }
}
