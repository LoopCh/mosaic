//! Linux: Mosaic's own TUN stack, prepared by a small privileged helper
//! (`crates/mosaic-tun-helper`, system-installed and granted `cap_net_admin`). The helper:
//!   1. creates a *persistent* TUN interface owned by the user, so the unprivileged
//!      Mosaic process can attach to it (TUNSETIFF on an interface you own needs no rights);
//!   2. after Mosaic has attached ("go"), sets the routes: 0/1 + 128/1 into the TUN,
//!      /32 bypass routes for node servers via the physical gateway, the system's DNS
//!      servers into the TUN, the interface DNS in systemd-resolved — and, unless the user
//!      turned it off, the rules that send Tailscale's own UDP around the tunnel
//!      (`Settings::tailscale_bypass`), so that Tailscale peers connect directly;
//!   3. waits until its stdin closes (Mosaic disconnected, quit or crashed) and removes
//!      everything again.
//! Mosaic's own direct sockets are bound to the physical interface (SO_BINDTODEVICE),
//! so they never loop back into the tunnel.
//!
//! Protocol on stdout: `created`, then `ready`, or `error: …` at any point.

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

pub const TUN_NAME: &str = "Mosaic";
pub const HELPER_ARG: &str = "run-v3";
pub const CLEAN_ARG: &str = "clean-v2";
/// The helper's protocol: 4 — `run-v3` with the Tailscale flag.
const HELPER_PROTOCOL: &[u8] = b"4\n";
/// Routing table where the helper keeps the route for Tailscale's marked UDP.
pub const EXEMPT_TABLE: &str = "42759";

// ---------------------------------------------------------------- shared helpers (both sides)

/// The physical default route: (interface, gateway) from /proc/net/route, lowest metric.
pub fn physical_default_route() -> Option<(String, Option<Ipv4Addr>)> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u32, String, Option<Ipv4Addr>)> = None;
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 || f[0] == TUN_NAME || f[1] != "00000000" || f[7] != "00000000" {
            continue;
        }
        let gw = u32::from_str_radix(f[2], 16).ok().map(|g| Ipv4Addr::from(g.to_le_bytes())).filter(|g| !g.is_unspecified());
        let metric: u32 = f[6].parse().unwrap_or(u32::MAX);
        if best.as_ref().map_or(true, |b| metric < b.0) {
            best = Some((metric, f[0].to_string(), gw));
        }
    }
    best.map(|(_, i, g)| (i, g))
}

pub fn ifindex(name: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex")).ok()?.trim().parse().ok()
}

/// Non-loopback IPv4 and IPv6 nameservers from /etc/resolv.conf.
pub fn resolv_nameservers() -> Vec<IpAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|v| v.split_whitespace().next())
        .filter_map(|v| v.split('%').next()?.parse::<IpAddr>().ok())
        .filter(|ip| !ip.is_loopback())
        .collect()
}

/// The privileged helper must be installed outside user-writable directories.
pub fn helper_binary() -> Result<PathBuf, String> {
    ["/usr/bin/mosaic-tun-helper", "/usr/local/libexec/mosaic/mosaic-tun-helper"]
        .iter()
        .filter_map(|path| crate::linux::system_binary(Path::new(path)).ok())
        .find(|path| std::process::Command::new(path).arg("--protocol").output().is_ok_and(|out| out.status.success() && out.stdout == HELPER_PROTOCOL))
        .ok_or_else(|| {
            let setup = "https://github.com/LoopCh/mosaic/blob/main/docs/BUILDING.md#tun-permissions";
            if std::env::var_os("APPIMAGE").is_some() {
                format!("Install the bundled mosaic-tun-helper from your AppImage before using TUN. Instructions: {setup}")
            } else {
                format!("Install a matching system mosaic-tun-helper from the Mosaic package. Instructions: {setup}")
            }
        })
}

/// Allow new engine endpoints through a held native TUN before probing them.
pub(crate) async fn prepare_bypass(server_ips: &[IpAddr]) -> Result<(), String> {
    let ips = server_ips.iter().filter(|ip| ip.is_ipv4()).map(ToString::to_string).collect::<Vec<_>>().join(",");
    prepare_held("bypass-v2", &[&ips]).await
}

/// Refresh the physical-interface exception before resolving engine endpoints.
pub(crate) async fn refresh_held_guard() -> Result<(), String> {
    prepare_held("guard-v3", &[]).await
}

async fn prepare_held(action: &str, extra: &[&str]) -> Result<(), String> {
    if !Path::new("/sys/class/net/Mosaic").exists() {
        return Err("The held TUN interface is gone. Unblock the internet before reconnecting".into());
    }
    let (phys, gw) = physical_default_route().ok_or("No physical IPv4 default route")?;
    let gw = gw.map(|gw| gw.to_string()).unwrap_or_else(|| "-".into());
    let mut command = tokio::process::Command::new(helper_binary()?);
    let out = tokio::time::timeout(std::time::Duration::from_secs(5),
        command.args([action, &phys, &gw]).args(extra).kill_on_drop(true).output())
        .await.map_err(|_| "Timed out preparing the held TUN routes")?
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
}

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;

#[repr(C)]
pub struct IfReq {
    name: [u8; 16],
    flags: libc::c_short,
    _pad: [u8; 22],
}

pub fn ifreq(name: &str) -> IfReq {
    let mut r = IfReq { name: [0; 16], flags: IFF_TUN | IFF_NO_PI, _pad: [0; 22] };
    r.name[..name.len().min(15)].copy_from_slice(&name.as_bytes()[..name.len().min(15)]);
    r
}

/// Open /dev/net/tun and attach to `name` (creates it if we have the right to).
pub fn open_tun(name: &str) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    let mut req = ifreq(name);
    if unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut req as *mut IfReq) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(owned)
}



// ---------------------------------------------------------------- checks (for the log)

/// What the routing table says about the tunnel: are the "everything into Mosaic" routes
/// in place, and would IPv6 go around them?
#[derive(Debug, Default)]
pub struct RouteCheck {
    /// The interface exists.
    pub iface: bool,
    /// Its state ("up", "down", "unknown" — a TUN nobody reads is "down").
    pub operstate: String,
    /// 0.0.0.0/1 and 128.0.0.0/1 → Mosaic.
    pub v4: bool,
    /// ::/1 and 8000::/1 → Mosaic.
    pub v6: bool,
    /// The system has an IPv6 default route of its own (IPv6 internet).
    pub v6_system: bool,
    /// `ignore_routes_with_linkdown` is set somewhere: routes into a TUN nobody reads
    /// would be skipped, so the kill switch would not hold after a crash.
    pub linkdown_ignored: Vec<String>,
}

impl RouteCheck {
    pub fn summary(&self) -> String {
        if !self.iface {
            return "interface 'Mosaic' is absent".into();
        }
        let v6 = match (self.v6, self.v6_system) {
            (true, _) => "IPv6 → Mosaic",
            (false, true) => "IPv6 NOT routed into Mosaic (the system has IPv6 internet)",
            (false, false) => "no IPv6 internet",
        };
        format!(
            "interface 'Mosaic' {} · IPv4 {} · {v6}{}",
            self.operstate,
            if self.v4 { "0/1 + 128/1 → Mosaic" } else { "routes into Mosaic MISSING" },
            if self.linkdown_ignored.is_empty() { String::new() } else { format!(" · {} = 1", self.linkdown_ignored.join(", ")) }
        )
    }

    /// Traffic that would go around the tunnel right now.
    pub fn leak(&self) -> Option<String> {
        if !self.iface || !self.v4 {
            return Some("the routes that send traffic into the tunnel are missing — traffic would go around it".into());
        }
        if self.v6_system && !self.v6 {
            return Some("IPv6 traffic is not routed into the tunnel, and this system has IPv6 internet — it would go around the tunnel".into());
        }
        None
    }
}

pub fn route_check() -> RouteCheck {
    let sys = Path::new("/sys/class/net").join(TUN_NAME);
    let mut c = RouteCheck { iface: sys.exists(), ..Default::default() };
    c.operstate = std::fs::read_to_string(sys.join("operstate")).map(|s| s.trim().to_string()).unwrap_or_default();
    let v4 = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let has4 = |dst: &str| {
        v4.lines().skip(1).any(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.len() >= 8 && f[0] == TUN_NAME && f[1] == dst && f[7] == "00000080"
        })
    };
    c.v4 = has4("00000000") && has4("00000080");
    let v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    let rows: Vec<Vec<&str>> = v6.lines().map(|l| l.split_whitespace().collect::<Vec<_>>()).filter(|f| f.len() >= 10).collect();
    let has6 = |dst: &str| rows.iter().any(|f| f[9] == TUN_NAME && f[0] == dst && f[1] == "01");
    c.v6 = has6("00000000000000000000000000000000") && has6("80000000000000000000000000000000");
    c.v6_system = rows.iter().any(|f| f[1] == "00" && f[0] == "00000000000000000000000000000000" && f[9] != "lo" && f[9] != TUN_NAME);
    for fam in ["ipv4", "ipv6"] {
        for dev in ["all", TUN_NAME] {
            let p = format!("/proc/sys/net/{fam}/conf/{dev}/ignore_routes_with_linkdown");
            if std::fs::read_to_string(&p).map(|v| v.trim() == "1").unwrap_or(false) {
                c.linkdown_ignored.push(format!("net.{fam}.conf.{dev}.ignore_routes_with_linkdown"));
            }
        }
    }
    c
}

#[derive(Default)]
pub(crate) struct GuardRoutes { present: bool, complete: bool }

impl GuardRoutes {
    pub(crate) fn is_complete(&self) -> bool { self.complete }
    pub(crate) fn any(&self) -> bool { self.present }
}

pub(crate) fn guard_routes() -> GuardRoutes {
    let Some(ip) = ["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"].into_iter()
        .find(|p| Path::new(p).is_file()) else { return GuardRoutes::default() };
    let read = |args: &[&str]| std::process::Command::new(ip).args(args).output().ok()
        .filter(|out| out.status.success()).map(|out| String::from_utf8_lossy(&out.stdout).into_owned()).unwrap_or_default();
    let mut guard = GuardRoutes { complete: true, ..Default::default() };
    for (family, prefixes) in [("-4", ["0.0.0.0/1", "128.0.0.0/1"]), ("-6", ["::/1", "8000::/1"])] {
        let legacy = read(&[family, "route", "show", "table", "main", "proto", "242"]);
        let dedicated = read(&[family, "route", "show", "table", "42760", "proto", "242"]);
        let rules = read(&[family, "-N", "-details", "rule", "show"]);
        let count = |routes: &str| prefixes.iter().filter(|prefix| routes.lines().any(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            fields.starts_with(&["blackhole", **prefix]) && fields.windows(2).any(|part| part == ["metric", "42760"])
        })).count();
        let main_rule = rules.lines().any(|line| line.split_whitespace().eq([
            "32764:", "from", "all", "lookup", "254", "suppress_prefixlength", "0", "proto", "242",
        ]));
        let fallback_rule = rules.lines().any(|line| matches!(line.split_whitespace().collect::<Vec<_>>().as_slice(),
            ["32765:", "not", "from", "all", "oif", _, "lookup", "42760", "proto", "242"]
            | ["32765:", "not", "from", "all", "oif", _, "[detached]", "lookup", "42760", "proto", "242"]
        ));
        let (old, new) = (count(&legacy), count(&dedicated));
        guard.present |= old + new > 0 || main_rule || fallback_rule;
        guard.complete &= old == prefixes.len() || (new == prefixes.len() && main_rule && fallback_rule);
    }
    guard
}

/// Where the kernel sends Tailscale's own UDP (fwmark 0x80000) to a public address right now.
/// `dev Mosaic` means it enters the tunnel and peers can only connect through relays.
pub fn marked_udp_route() -> Option<String> {
    let ip = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"].iter().map(Path::new).find(|p| p.is_file())?;
    let out = std::process::Command::new(ip).args(["-4", "route", "get", "203.0.113.10", "mark", "0x80000", "ipproto", "udp"]).output().ok()?;
    String::from_utf8_lossy(&out.stdout).lines().map(str::trim).find(|l| !l.is_empty()).map(str::to_string)
}

/// `ip route`, `ip -6 route` and `ip rule` as text (for the log and the diagnostic report:
/// other VPNs, Tailscale and policy routing show up here).
pub fn ip_snapshot() -> Vec<String> {
    let Some(ip) = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"].iter().map(Path::new).find(|p| p.is_file()) else {
        return vec!["`ip` (iproute2) not found".into()];
    };
    let mut out = Vec::new();
    for args in [&["-4", "route", "show"][..], &["-6", "route", "show"][..],
        &["-4", "route", "show", "table", "42760"][..], &["-6", "route", "show", "table", "42760"][..],
        &["-4", "route", "show", "table", EXEMPT_TABLE][..], &["-6", "route", "show", "table", EXEMPT_TABLE][..],
        &["-4", "rule", "show"][..], &["-6", "rule", "show"][..], &["-br", "link", "show"][..]] {
        out.push(format!("$ ip {}", args.join(" ")));
        match std::process::Command::new(ip).args(args).output() {
            Ok(o) => out.extend(String::from_utf8_lossy(&o.stdout).lines().filter(|l| !l.trim().is_empty()).map(|l| format!("  {l}"))),
            Err(e) => out.push(format!("  {e}")),
        }
    }
    out
}
