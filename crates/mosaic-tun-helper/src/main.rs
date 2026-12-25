//! mosaic-tun-helper: creates and configures the TUN interface for Mosaic's own
//! TUN stack on Linux. The system-installed helper carries `cap_net_admin`.
//! The Mosaic desktop app runs with the user’s normal permissions.
//!
//!   1. creates a *persistent* TUN interface owned by the user, so the unprivileged
//!      Mosaic process can attach to it (TUNSETIFF on an interface you own needs no rights);
//!   2. after Mosaic has attached ("go" on stdin), sets the routes: 0/1 + 128/1 into the
//!      TUN, /32 bypass routes for node servers via the physical gateway, the system's DNS
//!      servers into the TUN, the interface DNS in systemd-resolved, and — unless Mosaic says
//!      otherwise ("ts") — the rules that let Tailscale's own UDP go around the tunnel;
//!   3. waits for Mosaic's word on stdin and then:
//!      * `stop` — removes everything (Mosaic disconnected or quit);
//!      * `hold` — exits and leaves the interface and its routes (Mosaic reconnects; the
//!        next helper takes the interface over, so traffic never leaves the tunnel);
//!      * stdin closed without a word (Mosaic crashed): with the kill switch on, the
//!        interface and independent IPv4/IPv6 fallback routes stay; otherwise they are removed.
//!
//!   `clean-v2` removes a left-over interface (the user lifts the kill switch).
//!
//! Protocol on stdout: `created`, then `ready`, or `error: …`; `warn: …` lines are logged.
//!
//! Tailscale. Its daemon marks every packet it sends itself with fwmark 0x80000 and keeps
//! them out of its own tunnel with policy rules (pref 52xx: "marked → main"). Mosaic's 0/1
//! routes live in `main`, so those packets would enter Mosaic's TUN: UDP leaves a userspace
//! stack from another port, no peer can reach it back, and Tailscale falls back to DERP relays.
//! While Mosaic reads the TUN, two rules *before* Tailscale's own send marked **UDP** around
//! it instead: `main` without the routes into Mosaic (they are skipped by the interface group),
//! then a small table with the physical default route. Tailscale's addresses stay unreachable
//! there, exactly as Tailscale's own rules make them; marked TCP (control plane, DERP) still
//! follows the user's rules. The rules go away with the tunnel: while the kill switch blocks,
//! Tailscale's UDP is blocked like everything else.
//!
//! What it does at the end (stop, hold, Mosaic gone, a signal) is also appended to Mosaic's
//! log file (`MOSAIC_LOG`): when Mosaic is killed, nobody else is left to say what happened.
//! SIGTERM/SIGINT/SIGHUP (`pkill`, a closed terminal, logging out) count as "Mosaic is gone".

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("mosaic-tun-helper is only used on Linux");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
fn main() {
    imp::main();
}

#[cfg(target_os = "linux")]
mod imp {
    use std::io::{BufRead, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const TUN_NAME: &str = "Mosaic";
    const GUARD_PROTO: &str = "242";
    const GUARD_METRIC: &str = "42760";
    const GUARD_TABLE: &str = "42760";
    const GUARD_MAIN_PRIORITY: &str = "32764";
    const GUARD_PRIORITY: &str = "32765";
    const RTN_BLACKHOLE: &str = "6"; // ip -N prints Linux route types as numbers.
    const BYPASS_PROTO: &str = "243";
    const BYPASS_METRIC: &str = "42759";
    const GUARD_ROUTES: &[(&str, &str)] = &[("-4", "0.0.0.0/1"), ("-4", "128.0.0.0/1"), ("-6", "::/1"), ("-6", "8000::/1")];

    /// Tailscale's "bypass mark": every packet its daemon sends itself carries it.
    const TS_MARK: &str = "0x80000/0xff0000";
    /// Tailscale's rules start at base + 10; ours go right before its base.
    const TS_BASE: u32 = 5200;
    /// Interface group of the TUN: the rule for marked UDP skips routes into it.
    const TUN_GROUP: &str = "42759";
    /// Where marked UDP goes when `main` offers nothing but the route into Mosaic.
    const EXEMPT_TABLE: &str = "42759";
    const EXEMPT_METRIC: &str = "42759";
    /// Tailscale addresses are unreachable for its own traffic there, as in its own rules.
    const TAILNET_V4: &str = "100.64.0.0/10";
    const TAILNET_V6: &str = "fd7a:115c:a1e0::/48";
    /// Addresses that never exist — to ask the kernel where marked UDP goes.
    const PROBE_V4: &str = "203.0.113.10";
    const PROBE_V6: &str = "2001:db8::10";

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const TUNSETPERSIST: libc::c_ulong = 0x4004_54cb;
    const TUNSETOWNER: libc::c_ulong = 0x4004_54cc;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;

    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        flags: libc::c_short,
        _pad: [u8; 22],
    }

    fn open_tun(name: &str) -> std::io::Result<std::os::fd::OwnedFd> {
        use std::os::fd::FromRawFd;
        let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        let mut req = IfReq { name: [0; 16], flags: IFF_TUN | IFF_NO_PI, _pad: [0; 22] };
        let n = name.len().min(15);
        req.name[..n].copy_from_slice(&name.as_bytes()[..n]);
        if unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut req as *mut IfReq) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(owned)
    }


    const CAP_NET_ADMIN: u32 = 12;
    const CAP_NET_RAW: u32 = 13;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;

    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: libc::c_int,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    /// Make CAP_NET_ADMIN/RAW "ambient" so the `ip` and `resolvectl` we run inherit them.
    fn raise_ambient() -> Result<(), String> {
        let mut hdr = CapHeader { version: 0x2008_0522, pid: 0 };
        let mut data = [CapData::default(); 2];
        if unsafe { libc::syscall(libc::SYS_capget, &mut hdr as *mut CapHeader, data.as_mut_ptr()) } != 0 {
            return Err(format!("capget: {}", std::io::Error::last_os_error()));
        }
        let want = (1u32 << CAP_NET_ADMIN) | (1u32 << CAP_NET_RAW);
        if data[0].permitted & (1 << CAP_NET_ADMIN) == 0 {
            return Err("the helper has no CAP_NET_ADMIN (the permission was not granted)".into());
        }
        data[0].inheritable |= want & data[0].permitted;
        if unsafe { libc::syscall(libc::SYS_capset, &mut hdr as *mut CapHeader, data.as_ptr()) } != 0 {
            return Err(format!("capset: {}", std::io::Error::last_os_error()));
        }
        for cap in [CAP_NET_ADMIN, CAP_NET_RAW] {
            if data[0].permitted & (1 << cap) != 0
                && unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) } != 0
            {
                return Err(format!("raise ambient capability: {}", std::io::Error::last_os_error()));
            }
        }
        Ok(())
    }

    fn create_persistent(name: &str, uid: u32) -> Result<(), String> {
        use std::os::fd::AsRawFd;
        let fd = open_tun(name).map_err(|e| format!("create {name}: {e}"))?;
        let raw = fd.as_raw_fd();
        if unsafe { libc::ioctl(raw, TUNSETOWNER as _, uid as libc::c_ulong) } < 0 {
            return Err(format!("TUNSETOWNER: {}", std::io::Error::last_os_error()));
        }
        if unsafe { libc::ioctl(raw, TUNSETPERSIST as _, 1 as libc::c_ulong) } < 0 {
            return Err(format!("TUNSETPERSIST: {}", std::io::Error::last_os_error()));
        }
        Ok(()) // the fd closes; the interface stays (persistent) until `ip link del`
    }

    fn which(name: &str) -> Option<PathBuf> {
        ["/usr/sbin", "/sbin", "/usr/bin", "/bin"].iter().map(|d| Path::new(d).join(name)).find(|p| p.is_file())
    }

    fn system_command(program: &Path) -> Command {
        let mut command = Command::new(program);
        command.env_clear().current_dir("/");
        command
    }

    struct Ip(PathBuf);

    impl Ip {
        fn run(&self, args: &[&str]) -> Result<(), String> {
            self.read(args).map(|_| ())
        }

        fn read(&self, args: &[&str]) -> Result<String, String> {
            let out = system_command(&self.0).args(args).output().map_err(|e| format!("ip: {e}"))?;
            if out.status.success() {
                Ok(String::from_utf8_lossy(&out.stdout).into_owned())
            } else {
                Err(format!("ip {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
            }
        }
    }

    fn guard_interfaces(ip: &Ip, family: &str) -> Result<Vec<String>, String> {
        let output = ip.read(&[family, "-N", "-details", "rule", "show", "pref", GUARD_PRIORITY])?;
        Ok(output.lines().filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            match fields.as_slice() {
                [_, "not", "from", "all", "oif", name, "lookup", GUARD_TABLE, "proto", GUARD_PROTO]
                | [_, "not", "from", "all", "oif", name, "[detached]", "lookup", GUARD_TABLE, "proto", GUARD_PROTO] => Some((*name).to_owned()),
                _ => None,
            }
        }).collect())
    }

    fn guard_main_rule_exists(ip: &Ip, family: &str) -> Result<bool, String> {
        let output = ip.read(&[family, "-N", "-details", "rule", "show", "pref", GUARD_MAIN_PRIORITY])?;
        Ok(output.lines().any(|line| line.split_whitespace().skip(1).eq([
            "from", "all", "lookup", "254", "suppress_prefixlength", "0", "proto", GUARD_PROTO,
        ])))
    }

    fn install_guard(ip: &Ip, phys: &str) -> Result<(), String> {
        // A blackhole in main shadows even a socket bound to another interface. Use
        // main's specific routes first, then block fallback for unbound traffic.
        for &(family, dst) in GUARD_ROUTES {
            ip.run(&[family, "route", "replace", "blackhole", dst, "table", GUARD_TABLE, "proto", GUARD_PROTO, "metric", GUARD_METRIC])?;
        }
        for family in ["-4", "-6"] {
            if !guard_main_rule_exists(ip, family)? {
                ip.run(&[family, "rule", "add", "pref", GUARD_MAIN_PRIORITY, "lookup", "main", "suppress_prefixlength", "0", "protocol", GUARD_PROTO])?;
            }
            let interfaces = guard_interfaces(ip, family)?;
            if !interfaces.iter().any(|name| name == phys) {
                ip.run(&[family, "rule", "add", "pref", GUARD_PRIORITY, "not", "oif", phys, "lookup", GUARD_TABLE, "protocol", GUARD_PROTO])?;
            }
            for old in interfaces.iter().filter(|name| *name != phys) {
                delete_guard_rule(ip, family, old)?;
            }
        }
        remove_guard_routes(ip, "main")
    }

    fn delete_guard_rule(ip: &Ip, family: &str, name: &str) -> Result<(), String> {
        ip.run(&[family, "rule", "del", "pref", GUARD_PRIORITY, "not", "oif", name, "lookup", GUARD_TABLE, "protocol", GUARD_PROTO])
    }

    fn remove_guard_routes(ip: &Ip, table: &str) -> Result<(), String> {
        for &(family, dst) in GUARD_ROUTES {
            if let Err(e) = ip.run(&[family, "route", "del", "blackhole", dst, "table", table, "proto", GUARD_PROTO, "metric", GUARD_METRIC]) {
                let output = ip.read(&[family, "-N", "route", "show", "table", "all", "exact", dst, "proto", GUARD_PROTO])?;
                if output.lines().any(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    let route_table = fields.windows(2).find(|p| p[0] == "table").map_or("main", |p| p[1]);
                    fields.starts_with(&[RTN_BLACKHOLE, dst]) && route_table == table && fields.windows(2).any(|p| p == ["metric", GUARD_METRIC])
                }) {
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    fn remove_guard(ip: &Ip) -> Result<(), String> {
        for family in ["-4", "-6"] {
            for name in guard_interfaces(ip, family)? {
                delete_guard_rule(ip, family, &name)?;
            }
            if guard_main_rule_exists(ip, family)? {
                ip.run(&[family, "rule", "del", "pref", GUARD_MAIN_PRIORITY, "lookup", "main", "suppress_prefixlength", "0", "protocol", GUARD_PROTO])?;
            }
        }
        remove_guard_routes(ip, GUARD_TABLE)?;
        remove_guard_routes(ip, "main")
    }

    fn physical_route<'a>(phys: &'a str, gw: &'a str) -> Result<(&'a str, &'a str), String> {
        if !valid_interface(phys) {
            return Err("invalid physical interface".into());
        }
        if gw != "-" && gw.parse::<Ipv4Addr>().is_err() {
            return Err("invalid IPv4 gateway".into());
        }
        Ok((phys, gw))
    }

    /// A network device Mosaic may route through: exists, and is not its own TUN.
    fn valid_interface(name: &str) -> bool {
        !name.is_empty() && name.len() < 16 && name != TUN_NAME && name != "lo"
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            && Path::new("/sys/class/net").join(name).exists()
    }

    fn flush_bypass_table(ip: &Ip, family: &str, table: &str) -> Result<(), String> {
        // iproute2 fails to flush a table that has never been created. Check
        // all tables first, so a first launch works without hiding other errors.
        let routes = ip.read(&[family, "-N", "route", "show", "table", "all", "proto", BYPASS_PROTO])?;
        if routes.lines().any(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let id = fields.windows(2).find(|p| p[0] == "table").map_or("254", |p| p[1]);
            id == table
        }) {
            ip.run(&[family, "route", "flush", "table", table, "proto", BYPASS_PROTO])?;
        }
        Ok(())
    }

    fn clear_bypass(ip: &Ip) -> Result<(), String> {
        let flush = |family| flush_bypass_table(ip, family, "254");
        flush("-4").and(flush("-6"))
    }

    fn set_bypass(ip: &Ip, phys: &str, gw: &str, bypass: &[IpAddr]) -> Result<(), String> {
        clear_bypass(ip)?;
        let v6 = if bypass.iter().any(IpAddr::is_ipv6) {
            v6_default(&ip.read(&["-6", "route", "show", "default"])?, phys)
                .filter(|(_, dev)| valid_interface(dev))
        } else { None };
        for address in bypass {
            let (family, bits, gw, phys) = match address {
                IpAddr::V4(_) => ("-4", 32, gw, phys),
                IpAddr::V6(_) => match &v6 {
                    Some((g, d)) => ("-6", 128, g.as_str(), d.as_str()),
                    None => continue,
                },
            };
            let dst = format!("{address}/{bits}");
            let mut args = vec![family, "route", "replace", &dst];
            if gw != "-" {
                args.extend(["via", gw]);
            }
            args.extend(["dev", phys, "proto", BYPASS_PROTO, "metric", BYPASS_METRIC]);
            if let Err(e) = ip.run(&args) {
                let _ = clear_bypass(ip);
                return Err(e);
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ Tailscale

    /// The priority of Tailscale's first rule ("fwmark 0x80000 …" = its base + 10) as
    /// `ip rule show` lists it; 5200 — the base Tailscale uses — while it is not running.
    fn exempt_base(rules: &str) -> u32 {
        rules.lines()
            .filter_map(|line| {
                let f: Vec<_> = line.split_whitespace().collect();
                let pref = f.first()?.strip_suffix(':')?.parse::<u32>().ok()?;
                let mark = f.windows(2).find(|w| w[0] == "fwmark").map(|w| w[1])?;
                (mark.split('/').next() == Some("0x80000")).then_some(pref)
            })
            .min()
            .map_or(TS_BASE, |first| TS_BASE.min(first.saturating_sub(10)))
    }

    /// (gateway, device) as `ip route show` names them in one line.
    fn route_parts(line: &str) -> Option<(Option<&str>, &str)> {
        let f: Vec<_> = line.split_whitespace().collect();
        let dev = f.windows(2).find(|w| w[0] == "dev").map(|w| w[1])?;
        let gw = f.windows(2).find(|w| w[0] == "via").map(|w| w[1]);
        Some((gw, dev))
    }

    /// (gateway or "-", device) of the system's IPv6 default route — on `phys` when it has one.
    fn v6_default(routes: &str, phys: &str) -> Option<(String, String)> {
        let defaults: Vec<&str> = routes.lines().filter(|l| l.starts_with("default")).collect();
        let (gw, dev) = defaults.iter().copied().filter_map(route_parts).find(|(_, d)| *d == phys)
            .or_else(|| defaults.first().copied().and_then(route_parts))?;
        let gw = match gw {
            Some(g) if g.parse::<Ipv6Addr>().is_ok() => g.to_string(),
            Some(_) => return None,
            None => "-".to_string(),
        };
        Some((gw, dev.to_string()))
    }

    /// The two rules and the table of one address family; `Err` = it did not take.
    /// Returns the priority the rules were given.
    fn exempt_family(ip: &Ip, family: &str, phys: &str, gw: &str, tailnet: &str, probe: &str) -> Result<u32, String> {
        let base = exempt_base(&ip.read(&[family, "-N", "rule", "show"])?);
        let (first, second) = (base.to_string(), (base + 1).to_string());
        let mut args = vec![family, "route", "replace", "default"];
        if gw != "-" {
            args.extend(["via", gw]);
        }
        args.extend(["dev", phys, "table", EXEMPT_TABLE, "proto", BYPASS_PROTO, "metric", EXEMPT_METRIC]);
        ip.run(&args)?;
        ip.run(&[family, "route", "replace", "unreachable", tailnet, "table", EXEMPT_TABLE, "proto", BYPASS_PROTO, "metric", EXEMPT_METRIC])?;
        ip.run(&[family, "rule", "add", "pref", &first, "fwmark", TS_MARK, "ipproto", "udp", "lookup", "main", "suppress_ifgroup", TUN_GROUP])?;
        ip.run(&[family, "rule", "add", "pref", &second, "fwmark", TS_MARK, "ipproto", "udp", "lookup", EXEMPT_TABLE])?;
        if marked_udp_goes_into_tun(ip, family, probe)? {
            return Err(format!("{probe} is still routed into the tunnel"));
        }
        Ok(base)
    }

    /// Ask the kernel where Tailscale's UDP to a public address goes now.
    fn marked_udp_goes_into_tun(ip: &Ip, family: &str, probe: &str) -> Result<bool, String> {
        let out = ip.read(&[family, "route", "get", probe, "mark", "0x80000", "ipproto", "udp"])?;
        let f: Vec<_> = out.split_whitespace().collect();
        Ok(f.windows(2).any(|w| w == ["dev", TUN_NAME]))
    }

    fn remove_exempt_family(ip: &Ip, family: &str) -> Result<(), String> {
        for (table, grouped) in [(EXEMPT_TABLE, false), ("main", true)] {
            // One `ip rule del` takes one rule.
            for _ in 0..4 {
                let mut args = vec![family, "rule", "del", "fwmark", TS_MARK, "ipproto", "udp", "table", table];
                if grouped {
                    args.extend(["suppress_ifgroup", TUN_GROUP]);
                }
                if ip.run(&args).is_err() {
                    break;
                }
            }
        }
        flush_bypass_table(ip, family, EXEMPT_TABLE)
    }

    /// Undo `install_exempt` — whatever priority its rules received.
    fn remove_exempt(ip: &Ip) -> Result<(), String> {
        remove_exempt_family(ip, "-4")?;
        remove_exempt_family(ip, "-6")
    }

    /// Let Tailscale's own UDP skip the tunnel, so that peers connect directly instead of
    /// through DERP relays. `Err` = it did not work, and nothing stays behind. Ok: what was
    /// done, for the log.
    fn install_exempt(ip: &Ip, phys: &str, gw: &str, ipv6: bool) -> Result<String, String> {
        // Routes into Mosaic belong to this group, so the first rule can skip them.
        ip.run(&["link", "set", "dev", TUN_NAME, "group", TUN_GROUP])?;
        let v4 = match exempt_family(ip, "-4", phys, gw, TAILNET_V4, PROBE_V4) {
            Ok(base) => format!("IPv4: rules pref {base}/{}", base + 1),
            Err(e) => {
                let _ = remove_exempt(ip);
                return Err(e);
            }
        };
        let mut report = vec![v4];
        if ipv6 {
            // IPv6 goes the same way when the system has IPv6 internet; without it there is
            // nothing to go around the tunnel with.
            let v6 = ip.read(&["-6", "route", "show", "default"]).map_err(|e| format!("IPv6 skipped: {e}")).and_then(|routes| {
                match v6_default(&routes, phys) {
                    Some((gw6, dev)) if valid_interface(&dev) => exempt_family(ip, "-6", &dev, &gw6, TAILNET_V6, PROBE_V6)
                        .map(|base| format!("IPv6: rules pref {base}/{}", base + 1))
                        .map_err(|e| format!("IPv6 skipped: {e}")),
                    _ => Ok("no IPv6 internet".into()),
                }
            });
            match v6 {
                Ok(summary) => report.push(summary),
                Err(e) => {
                    let _ = remove_exempt_family(ip, "-6");
                    report.push(e);
                }
            }
        }
        Ok(report.join(" · "))
    }

    fn ip_command() -> Result<Ip, String> {
        raise_ambient()?;
        let path = which("ip").ok_or("the `ip` command (iproute2) was not found")?;
        Ok(Ip(path))
    }

    fn interface_exists() -> bool {
        Path::new("/sys/class/net").join(TUN_NAME).exists()
    }

    fn check_owner() -> Result<(), String> {
        let path = Path::new("/sys/class/net").join(TUN_NAME).join("owner");
        let owner = std::fs::read_to_string(path).map_err(|e| format!("cannot check the Mosaic TUN owner: {e}"))?;
        let uid = unsafe { libc::getuid() };
        if uid != 0 && owner.trim().parse::<u32>() != Ok(uid) {
            return Err("the Mosaic TUN belongs to another user".into());
        }
        Ok(())
    }

    fn say(line: &str) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }

    /// 2026-11-10T05:38:12.345Z (the format of Mosaic's log).
    fn utc_now() -> String {
        let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        let secs = ms / 1000;
        let days = (secs / 86_400) as i64;
        let sod = secs % 86_400;
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z", sod / 3600, sod / 60 % 60, sod % 60, ms % 1000)
    }

    /// Append a line to Mosaic's log file (if Mosaic told us where it is).
    fn log(level: &str, msg: &str) {
        let Some(path) = std::env::var_os("MOSAIC_LOG") else { return };
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(path) {
            let _ = writeln!(f, "{} {:<5} [tun-helper] {msg}", utc_now(), level.to_uppercase());
        }
    }

    enum Event {
        Line(String),
        Closed,
        Signal(i32),
    }

    /// Stdin lines and termination signals, in one queue. The signals are blocked in every
    /// thread and taken by `sigwait`, so the helper always gets to clean up (or to hold).
    /// Children (`ip`, `resolvectl`) start with an empty signal mask (std resets it).
    fn events() -> std::sync::mpsc::Receiver<Event> {
        let (tx, rx) = std::sync::mpsc::channel();
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                libc::sigaddset(&mut set, sig);
            }
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            let tx = tx.clone();
            std::thread::spawn(move || loop {
                let mut sig: libc::c_int = 0;
                if libc::sigwait(&set, &mut sig) == 0 && tx.send(Event::Signal(sig)).is_err() {
                    return;
                }
            });
        }
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            loop {
                let mut line = String::new();
                match stdin.lock().read_line(&mut line) {
                    Ok(0) | Err(_) => {
                        let _ = tx.send(Event::Closed);
                        return;
                    }
                    Ok(_) => {
                        if tx.send(Event::Line(line.trim().to_string())).is_err() {
                            return;
                        }
                    }
                }
            }
        });
        rx
    }

    fn signal_name(sig: i32) -> &'static str {
        match sig {
            libc::SIGTERM => "SIGTERM",
            libc::SIGINT => "SIGINT",
            libc::SIGHUP => "SIGHUP",
            _ => "a signal",
        }
    }

    /// Arguments: run-v4 <physical-if> <gateway or -> <bypass ips, comma> <dns ips, comma> <ipv6 0|1> <ks|-> <ts|->
    pub fn main() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.first().map(String::as_str) == Some("--protocol") {
            println!("5");
            return;
        }
        let result = match args.first().map(String::as_str) {
            Some("clean-v2") if args.len() == 1 => clean(),
            Some("bypass-v3") if args.len() == 4 => prepare_bypass(&args[1], &args[2], &args[3]),
            Some("guard-v3") if args.len() == 3 => refresh_held_guard(&args[1], &args[2]),
            Some("run-v4") => helper(&args[1..]),
            _ => Err("mosaic-tun-helper is started by Mosaic".into()),
        };
        if let Err(e) = result {
            say(&format!("error: {e}"));
            std::process::exit(1);
        }
    }

    fn prepare_bypass(phys: &str, gw: &str, bypass: &str) -> Result<(), String> {
        check_owner()?;
        let (phys, gw) = physical_route(phys, gw)?;
        set_bypass(&ip_command()?, phys, gw, &split_list(bypass)?)
    }

    fn refresh_held_guard(phys: &str, gw: &str) -> Result<(), String> {
        check_owner()?;
        let (phys, _) = physical_route(phys, gw)?;
        let ip = ip_command()?;
        install_guard(&ip, phys)?;
        clear_bypass(&ip)
    }

    /// Lift the kill switch: remove the interface a crashed or held run left behind.
    fn clean() -> Result<(), String> {
        let ip = ip_command()?;
        if interface_exists() {
            check_owner()?;
            ip.run(&["link", "del", TUN_NAME])?;
        }
        remove_guard(&ip)?;
        remove_exempt(&ip)?;
        clear_bypass(&ip)?;
        say("clean");
        Ok(())
    }

    fn split_list<T: std::str::FromStr>(s: &str) -> Result<Vec<T>, String> {
        s.split(',').filter(|x| !x.is_empty() && *x != "-")
            .map(|s| s.parse().map_err(|_| "invalid IP address".into())).collect()
    }

    fn helper(args: &[String]) -> Result<(), String> {
        if args.len() != 7 {
            return Err("usage: run-v4 <if> <gw|-> <bypass> <dns> <ipv6> <ks|-> <ts|->".into());
        }
        let uid = unsafe { libc::getuid() };
        let (phys, gw) = physical_route(&args[0], &args[1])?;
        let bypass = split_list::<IpAddr>(&args[2])?;
        let dns_routes = split_list::<IpAddr>(&args[3])?;
        let ipv6 = args[4] == "1";
        let kill_switch = args[5] == "ks";
        let tailscale = args[6] == "ts";

        let ip = ip_command()?;
        let rx = events();

        let exists = interface_exists();
        if exists {
            check_owner()?;
        }
        create_persistent(TUN_NAME, uid)?;
        let mut keep = exists && kill_switch;
        let res = (|| -> Result<(), String> {
            // Nothing from an earlier session that did not get to clean up.
            remove_exempt(&ip)?;
            if kill_switch {
                install_guard(&ip, phys)?;
            }
            let _ = ip.run(&["addr", "flush", "dev", TUN_NAME]);
            ip.run(&["addr", "add", "172.19.0.1/30", "dev", TUN_NAME])?;
            ip.run(&["link", "set", TUN_NAME, "mtu", "1500", "up"])?;
            if ipv6 {
                ip.run(&["-6", "addr", "add", "fdfe:dcba:9876::1/126", "dev", TUN_NAME])?;
            }
            say("created");
            // Wait for Mosaic to attach to the interface.
            match rx.recv() {
                Ok(Event::Line(l)) if l == "go" => {}
                Ok(Event::Signal(sig)) => return Err(format!("stopped by {} while starting", signal_name(sig))),
                _ => return Err("Mosaic did not attach to the interface".into()),
            }
            set_bypass(&ip, phys, gw, &bypass)?;
            // DNS servers in the local network would otherwise be reached directly (on-link route).
            for d in &dns_routes {
                let (family, prefix) = if d.is_ipv4() { ("-4", 32) } else { ("-6", 128) };
                let dst = format!("{d}/{prefix}");
                if let Err(e) = ip.run(&[family, "route", "replace", &dst, "dev", TUN_NAME]) {
                    say(&format!("warn: {e}"));
                }
            }
            for half in ["0.0.0.0/1", "128.0.0.0/1"] {
                ip.run(&["route", "replace", half, "dev", TUN_NAME])?;
            }
            if ipv6 {
                for half in ["::/1", "8000::/1"] {
                    ip.run(&["-6", "route", "replace", half, "dev", TUN_NAME])?;
                }
            }
            if tailscale {
                // Tailscale's own UDP would otherwise be re-sent from inside the tunnel and
                // no peer could reach it: relays only. A failure here is not a reason to
                // refuse the connection — Tailscale works through its relays, as before.
                match install_exempt(&ip, phys, gw, ipv6) {
                    Ok(what) => say(&format!("Tailscale: its own UDP goes around the tunnel ({what}, table {EXEMPT_TABLE})")),
                    Err(e) => say(&format!("warn: Tailscale's UDP still enters the tunnel, so peers connect through relays: {e}")),
                }
            }
            // systemd-resolved: send all names to the tunnel (the "~." routing domain makes this
            // link the only one used). With CAP_NET_ADMIN no password is asked.
            if let Some(rc) = which("resolvectl") {
                let ok = system_command(&rc).args(["dns", TUN_NAME, "172.19.0.2"]).status().map(|s| s.success()).unwrap_or(false);
                if ok {
                    let _ = system_command(&rc).args(["domain", TUN_NAME, "~."]).status();
                    let _ = system_command(&rc).args(["default-route", TUN_NAME, "true"]).status();
                    let _ = system_command(&rc).args(["flush-caches"]).status();
                }
            }
            if !kill_switch {
                remove_guard(&ip)?;
            }
            if kill_switch {
                say("kill switch on: fallback blackhole routes are installed");
            }
            say("ready");
            log("info", &format!("tunnel up (pid {}, kill switch {})", std::process::id(), if kill_switch { "on" } else { "off" }));
            // Until Mosaic says what to do, or its end of stdin closes (it crashed / was
            // killed), or someone stops the helper itself.
            let gone = |why: &str| {
                if kill_switch {
                    log("warn", &format!("{why} — kill switch on: the interface and fallback routes stay, default-route traffic is blocked until Mosaic connects again or “Unblock” is pressed"));
                } else {
                    log("info", &format!("{why} — kill switch off: removing the interface, traffic goes direct again"));
                }
            };
            loop {
                match rx.recv() {
                    Ok(Event::Line(l)) if l == "stop" => {
                        log("info", "Mosaic disconnected: removing the interface");
                        keep = false;
                        break;
                    }
                    Ok(Event::Line(l)) if l == "hold" => {
                        log("info", "Mosaic reconnects: the interface stays for the next session");
                        keep = true;
                        break;
                    }
                    Ok(Event::Line(_)) => {}
                    Ok(Event::Signal(sig)) => {
                        gone(&format!("the helper got {}", signal_name(sig)));
                        keep = kill_switch;
                        break;
                    }
                    Ok(Event::Closed) | Err(_) => {
                        gone("Mosaic is gone without a word (crashed or killed)");
                        keep = kill_switch;
                        break;
                    }
                }
            }
            Ok(())
        })();
        if keep {
            // The interface and its routes stay: all traffic goes into a tunnel nobody reads —
            // Tailscale's UDP included, like any other.
            return remove_exempt(&ip).and(clear_bypass(&ip)).and(res);
        }
        clear_bypass(&ip)?;
        ip.run(&["link", "del", TUN_NAME])?;
        remove_guard(&ip)?;
        remove_exempt(&ip)?;
        log("info", "interface removed");
        if let Err(e) = &res {
            log("error", e);
        }
        res
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn rules_go_right_before_tailscale_s() {
            let tailscale = "5210:\tfrom all fwmark 0x80000/0xff0000 lookup main\n5230:\tfrom all fwmark 0x80000/0xff0000 lookup default\n";
            assert_eq!(exempt_base(&format!("0:\tfrom all lookup local\n{tailscale}32766:\tfrom all lookup main\n")), 5200);
            // Not running yet: its usual base.
            assert_eq!(exempt_base("0:\tfrom all lookup local\n32766:\tfrom all lookup main\n"), 5200);
            assert_eq!(exempt_base(""), 5200);
            // A shifted base (Tailscale moves to 13xx on some routers): before it all the same.
            assert_eq!(exempt_base("1310:\tfrom all fwmark 0x80000/0xff0000 lookup main\n"), 1300);
            // Without the mask, as an older `ip` prints it.
            assert_eq!(exempt_base("5210:\tfrom all fwmark 0x80000 lookup main\n"), 5200);
            // Another program's mark is not Tailscale's.
            assert_eq!(exempt_base(&format!("100:\tfrom all fwmark 0x8000/0xff00 lookup 1\n{tailscale}")), 5200);
        }

        #[test]
        fn ipv6_default_route_prefers_the_physical_interface() {
            let ra = "default via fe80::1 dev wlan0 proto ra metric 1024 expires 1234sec\ndefault via fe80::2 dev enp4s0 proto ra metric 100\n";
            assert_eq!(v6_default(ra, "enp4s0"), Some(("fe80::2".into(), "enp4s0".into())));
            // Only another device has one.
            assert_eq!(v6_default("default via fe80::1 dev wlan0 metric 1024\n", "enp4s0"), Some(("fe80::1".into(), "wlan0".into())));
            // On-link, without a gateway.
            assert_eq!(v6_default("default dev ppp0 metric 1\n", "enp4s0"), Some(("-".into(), "ppp0".into())));
            // Only specific routes: no IPv6 internet.
            assert_eq!(v6_default("2001:db8::/32 dev wg0\n", "enp4s0"), None);
            assert_eq!(v6_default("", "enp4s0"), None);
        }
    }
}
