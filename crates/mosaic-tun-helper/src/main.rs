//! mosaic-tun-helper: creates and configures the TUN interface for Mosaic's own
//! TUN stack on Linux. The system-installed helper carries `cap_net_admin`.
//! The Mosaic desktop app runs with the user’s normal permissions.
//!
//!   1. creates a *persistent* TUN interface owned by the user, so the unprivileged
//!      Mosaic process can attach to it (TUNSETIFF on an interface you own needs no rights);
//!   2. after Mosaic has attached ("go" on stdin), sets the routes: 0/1 + 128/1 into the
//!      TUN, /32 bypass routes for node servers via the physical gateway, the system's DNS
//!      servers into the TUN, and the interface DNS in systemd-resolved;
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
    use std::net::{IpAddr, Ipv4Addr};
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
        if phys.is_empty() || phys.len() >= 16 || phys == TUN_NAME || phys == "lo"
            || !phys.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            || !Path::new("/sys/class/net").join(phys).exists()
        {
            return Err("invalid physical interface".into());
        }
        if gw != "-" && gw.parse::<Ipv4Addr>().is_err() {
            return Err("invalid IPv4 gateway".into());
        }
        Ok((phys, gw))
    }

    fn set_bypass(ip: &Ip, phys: &str, gw: &str, bypass: &[Ipv4Addr]) -> Result<(), String> {
        for address in bypass {
            let dst = format!("{address}/32");
            let mut args = vec!["-4", "route", "replace", &dst];
            if gw != "-" {
                args.extend(["via", gw]);
            }
            args.extend(["dev", phys, "proto", BYPASS_PROTO, "metric", BYPASS_METRIC]);
            ip.run(&args)?;
        }
        Ok(())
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

    /// Arguments: run-v2 <physical-if> <gateway or -> <bypass ips, comma> <dns ips, comma> <ipv6 0|1> [ks]
    pub fn main() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.first().map(String::as_str) == Some("--protocol") {
            println!("3");
            return;
        }
        let result = match args.first().map(String::as_str) {
            Some("clean-v2") if args.len() == 1 => clean(),
            Some("bypass-v2") if args.len() == 4 => prepare_bypass(&args[1], &args[2], &args[3]),
            Some("guard-v3") if args.len() == 3 => refresh_held_guard(&args[1], &args[2]),
            Some("run-v2") => helper(&args[1..]),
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
        install_guard(&ip_command()?, phys)
    }

    /// Lift the kill switch: remove the interface a crashed or held run left behind.
    fn clean() -> Result<(), String> {
        let ip = ip_command()?;
        if interface_exists() {
            check_owner()?;
            ip.run(&["link", "del", TUN_NAME])?;
        }
        remove_guard(&ip)?;
        ip.run(&["-4", "route", "flush", "proto", BYPASS_PROTO])?;
        say("clean");
        Ok(())
    }

    fn split_list<T: std::str::FromStr>(s: &str) -> Result<Vec<T>, String> {
        s.split(',').filter(|x| !x.is_empty() && *x != "-")
            .map(|s| s.parse().map_err(|_| "invalid IP address".into())).collect()
    }

    fn helper(args: &[String]) -> Result<(), String> {
        if !(5..=6).contains(&args.len()) {
            return Err("usage: run-v2 <if> <gw|-> <bypass> <dns> <ipv6> [ks]".into());
        }
        let uid = unsafe { libc::getuid() };
        let (phys, gw) = physical_route(&args[0], &args[1])?;
        let bypass = split_list::<Ipv4Addr>(&args[2])?;
        let dns_routes = split_list::<IpAddr>(&args[3])?;
        let ipv6 = args[4] == "1";
        let kill_switch = args.get(5).map(String::as_str) == Some("ks");

        let ip = ip_command()?;
        let rx = events();

        let exists = interface_exists();
        if exists {
            check_owner()?;
        }
        create_persistent(TUN_NAME, uid)?;
        let mut keep = exists && kill_switch;
        let res = (|| -> Result<(), String> {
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
            // The interface and its routes stay: all traffic goes into a tunnel nobody reads.
            return res;
        }
        ip.run(&["-4", "route", "flush", "proto", BYPASS_PROTO])?;
        ip.run(&["link", "del", TUN_NAME])?;
        remove_guard(&ip)?;
        log("info", "interface removed");
        if let Err(e) = &res {
            log("error", e);
        }
        res
    }
}
