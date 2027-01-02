# Changelog

Newest first. Versions before 0.5 cover Windows only.

## 0.15.4 — Slint desktop beta

- Edit protocol, transport and security fields. Secrets are masked by default.
- Connect, disconnect and select a node from the tray. Confirm mode changes during a session.
- Group connections by application, inspect a recorded route alongside a draft,
  flag overlapping rules and remember the last view and sorting preferences.
- Restore engine details, reorganize settings and add log filters, history,
  folder access and side-by-side site diagnostics.

## 0.15.3 — Slint desktop beta

- Restore the desktop sidebar, home layout, server and subscription list,
  manual proxy form and a two-minute traffic chart with a shared scale.
- Create routing drafts from a connection, a group or a selection. Review
  the matcher, values, destination and priority before saving the rules.
- Preview a connection's route against the draft, group and sort traffic,
  and add country, ad blocking and default routing presets.

## 0.15.2 — Slint desktop beta

- Remove Smart Connect from Slint. An unavailable server no longer triggers
  automatic selection of a different server, even with an older profile.
- Keep manual latency checks, startup auto-connect and the shared preference
  for clients that still support Smart Connect.

## 0.15.1 — Slint desktop beta

- Restore the four-colour Mosaic connection control, with progress tied to
  connection stages and separate download and upload charts.
- Refresh the sidebar, server cards, rules, settings, diagnostics and logs.
  Flag badges use only information already present in server names.
- Keep the VPN controller, profile format and stable release unchanged.

## 0.15.0 — Slint desktop beta

- Separate Linux and Windows x64 desktop client with the live Rust controller,
  software rendering, native tray and lightweight traffic monitoring.
- Manage servers and subscriptions, preview routing, compare HTTPS results,
  inspect connections and logs, and configure engines and network protections.
- Reject stale settings and profile writes in Slint, recheck Smart Connect
  decisions before switching, and finish background cleanup on normal exit.
- Uses the same profile and instance guard as Tauri. Quit the other client
  before switching. See [beta notes](app/slint/README.md) for permissions and limitations.
  The stable desktop release and Android UI remain on 0.14.0.

## 0.14.0 — Website diagnostics

- Check up to five HTTPS domains on demand through one or two nodes in an active
  session, without changing the selected node, routes or Smart Connect scores.
  Checks explicitly use the chosen nodes even when normal rules would block or
  bypass the site. No direct fallback. The usual route is shown as an estimate.
- See SOCKS, TLS certificate verification, HTTP status and timings independently
  of the optional remote DNS check. Cancel the batch or retry after changing nodes.
- Only the domain is used from HTTPS links. Checks request `/` without cookies,
  skip redirects and do not save browsing history. Copy results without host or
  node names. The chosen nodes and optional DNS service can see the domain.

## 0.13.11 — Subscription privacy and connection reliability

- Keep subscription URLs and rejected share links out of network errors, new logs and diagnostics.
  Review older raw log files before sharing them.
- Keep identical nodes from different sources independent. A partially parsed update retains
  the previous nodes and shows a warning until a complete refresh succeeds.
- Isolate invalid profiles when Xray or sing-box identifies the rejected outbound. Detect engine
  exits, block missing routes and validate the specific engine during updates.
- Resolve node names concurrently on Android and Linux TUN, allow cancellation during DNS,
  and prepare temporary latency tests the same way. Refresh Android VPN status after failures.
- Restore previous Windows, GNOME and KDE proxy settings on disconnect. Handle IPv6 server
  routes on dual-stack desktops and protect subsequent STUN packets on direct UDP flows.
- Linux TUN: fix first launch with empty route tables and clear stale server routes on hold.
  **AppImage users:** [install the matching protocol 5 helper](docs/BUILDING.md#tun-permissions).

## 0.13.10 — Xray connection fix

- Fix startup on Android, Windows and Linux with Xray 26.12.22. Mosaic now writes flat outbound
  settings for VLESS, VMess, Trojan, Shadowsocks, SOCKS and HTTP. Existing profiles are preserved.
- Skip Xray nodes that request disabled certificate verification or use unencrypted VLESS or Trojan
  on public IPs, so they no longer prevent other nodes from starting. The log explains the reason.
- Check the generated configuration with the bundled Xray during packaging.

## 0.13.9 — Tailscale direct connections

- **Tailscale on Linux** no longer falls back to DERP relays while Mosaic TUN is on. Tailscale's own UDP
  (endpoint discovery, peers) goes around the tunnel, so peers connect directly; its TCP still follows the
  rules. The setting *Tailscale: direct connections* is on by default; while the kill switch blocks, this
  traffic is blocked like everything else.
- **Linux TUN** uses the updated helper bundled in the platform packages. AppImage users can extract and
  install the matching helper using the [Linux TUN setup instructions](docs/BUILDING.md#tun-permissions).

## 0.13.7 — Android app picker layout

- Keep the search field at its normal height and leave room for the scrollable app list on small screens.
- Open the app picker from the current VPN app mode and choose any of the three modes directly in the dialog.

## 0.13.6 — Android app selection

- Save the selected apps and VPN mode together. Refresh the installed app list whenever the picker opens.
- Require at least one installed app in “Only chosen” mode to prevent an empty allowlist from routing all apps through the VPN.
- Apply settings to an active VPN in order and keep the picker controls visible above the keyboard and system bars on Android 15 and later.

## 0.13.5 — routing, profile saving, and subscriptions

- Apply node removals immediately to new connections. Rules that explicitly target a removed node block traffic.
- Report profile write failures and keep the previous settings and rules active when a save fails.
- Ignore outdated subscription downloads, including responses that arrive after a subscription is removed.
- Try AAAA records when a direct DNS lookup for A records returns SERVFAIL.
- Report partial and total subscription refresh failures on both Home and Nodes.

## 0.13.4 — subscription downloads

- Adding and refreshing subscriptions uses Mosaic's default User-Agent when the profile field is blank.
- Subscription HTTP status errors display the status code without exposing the subscription URL or its token.

## 0.13.3 — Linux TUN Direct routes

- **Direct routing on Linux** keeps the physical gateway available with the TUN kill switch enabled.
  Fallback routes in a separate routing table block ordinary IPv4 and IPv6 traffic if the tunnel disappears.
- **Direct DNS** retries over TCP against the configured server if UDP fails or returns a truncated response.
- **Linux TUN** uses the updated helper bundled in the platform packages. AppImage users can extract and
  install the matching helper using the [Linux TUN setup instructions](docs/BUILDING.md#tun-permissions).

## 0.13.2 — Linux settings and latency checks

- **Linux settings** now finish loading and saving without the kill-switch panel raising a JavaScript error.
- **Latency and route health checks** restore the default test URL when loading an affected profile. A blank
  field uses the default, valid custom HTTP/HTTPS URLs are kept, and unsupported schemes are rejected on save.

## 0.13.1 — Arch Linux package and Windows installer

- **Arch Linux x86_64** can install Mosaic and its TUN helper together from a `.pkg.tar.zst` release asset.
- **AppImage** includes the matching TUN helper. The connection error links to the extraction and installation
  instructions, and the Linux build verifies the helper before publishing the image.
- **Windows** installs Mosaic in `Program Files\Mosaic` for TUN. The installer skips directory selection and
  ignores `/D=`. Remove an older installation in a different directory before installing this version.

## 0.13.0 — rule validation and a lighter interface

- **Draft rule validation** marks invalid IP addresses, subnets and port ranges inline before applying.
  Duplicate conditions and rules fully covered by earlier entries are shown as warnings.
- **Rule workflow** keeps draft edits when switching screens. The Connections screen can load a
  destination into the route preview and compare the recorded route with the draft.
- **Mobile navigation** uses four labeled sections and a More menu for engines, logs and settings.
- **WebView performance** keeps fewer log rows on screen, updates them incrementally and releases
  the rendered lists for logs, connections and nodes when leaving those screens. Older log entries
  can be shown on demand, and filtering still searches the retained history.

## 0.12.0 — route preview, rule profiles and native TUN

- **Route preview** evaluates the current draft using the same rule order as live routing.
  Check a domain or IP, port and optional application before applying.
- **Rule profiles** copy and load rules and the final target as JSON. Profiles carry node references,
  and the editor flags missing nodes so they can be reassigned before applying.
- **Native Rust TUN** is used on Windows, Linux and Android. Existing TUN settings migrate automatically.
  Xray and sing-box continue to serve as node engines.
- **VPN protection** checks desktop IPv4/IPv6 routes and system DNS during connection. Linux native TUN
  keeps IPv4/IPv6 fallback routes for the kill switch if the interface is lost.
- **Proxy and update fixes** close client connections on disconnect, require a password for LAN sharing,
  and preserve untouched engine files if an update fails partway.
- **Installation** requires a matching system TUN helper on Linux and a Program Files installation for
  elevated TUN on Windows. See [Building Mosaic](docs/BUILDING.md#tun-permissions).

## 0.11.5 — routes on Home, watching the nodes rules use

- **Routes on Home**: when rules send traffic to more than one node, Home lists them — the active node and every
  node a rule (or “everything else”) uses, with what goes there (`geosite:youtube, googlevideo.com and 1 more`)
  and, while connected, whether it answers. A click on the state checks that node; hovering shows the error.
- **Nodes used by rules are watched**, not only the active one: every 20 s, right after connecting, and at once
  when real traffic through a node keeps failing (three new connections in a row with nothing back). Two failed
  checks in a row = “does not answer”.
- **When one of them stops answering**: Home says “Not everything works — ‘Germany’ does not answer: geosite:netflix,
  … do not work; this traffic is blocked, it does not go around the VPN”, with “Check again” and “Rules”; the tray
  icon turns yellow and its tooltip names the node; the log gets a line, and another when it answers again.
  Nothing else is blocked — the kill switch stays what it is (protection when Mosaic or the tunnel is down).
- Real traffic also wakes the check of the active node: failing connections trigger it right away instead of
  waiting up to 20 s.
- Rules that point to a deleted node are shown as such (their traffic is blocked).
- The diagnostic report lists the routes and their state.
- **Android**: the VPN notification is the status line here — when the server or a node some rules use stops
  answering, it says so (“Connected · not everything works — does not answer: Germany …”) and goes back when it
  answers again. Phones have no hover: errors are written under the node (node list, routes) instead of a hover
  card, and a tap (which checks the node) no longer leaves a card stuck on the screen. The proxy form is laid out
  for narrow screens (type + port, server, login + password).

## 0.11.4 — testing nodes added while connected, one-node test

- **Fixed: nodes added while connected** failed the latency test with “engine did not start” until Mosaic was
  restarted — their engines are started with the connection. Now they are tested with temporary engines;
  choosing such a node, or a rule that sends traffic to it, reconnects so that it runs (before, choosing it
  showed an error and the rule silently blocked).
- **Test one node**: click its latency (or “test”) in the node list.
- **Errors on hover**: pointing at a node's latency shows a card at once with the whole error (or what the
  numbers mean) — the native tooltip waited a second and cut long messages.

## 0.11.3 — editing nodes, https:// health check

- **Editing nodes** (✎ next to a node): name, server, port and every field the node really has — UUID, passwords,
  flow, cipher, path / host / gRPC service, SNI, ALPN, fingerprint, REALITY keys, WireGuard keys and addresses, and
  for proxies the type (SOCKS5 / HTTP / HTTPS), login and password. The node keeps its id, so rules that send
  traffic to it keep working; a running node restarts only when more than its name changed. Nodes from a
  subscription can be edited too, with a warning that its next update brings the original back.
- **`https://` test URL** for the latency test and the health check: through the node to port 443, a TLS
  ClientHello, the time to the server's answer — the path is proven without a TLS library and without the
  port-80 CONNECT that some proxies refuse. `http://` stays the default (a real request, also a warm-connection RTT).

## 0.11.2 — SOCKS5 and HTTP proxies as nodes

- **New node types: SOCKS5 and HTTP / HTTPS proxies**, with or without a login. Add one by hand (Nodes → Add →
  “SOCKS5 / HTTP proxy…”: type, server, port, login, password, name) or paste a link: `socks5://user:pass@host:port#name`,
  `socks://BASE64(user:pass)@host:port` (v2rayN), `http://…`, `https://…` (an HTTP proxy over TLS). Clash (`socks5`,
  `http`) and sing-box (`socks`, `http`) configs import them too.
- They are nodes like any other: select one, or send only some sites to it with a rule — e.g. `youtube.com →
  Poland proxy`, everything else through your main node or direct. Both engines run them (Xray and sing-box).
- **HTTP proxies carry no UDP**: UDP for them (QUIC, calls) is refused at once, so apps fall back to TCP instead of
  waiting; the log says so once a minute per destination. SOCKS5 carries UDP.
- An `http(s)://host:port` address with nothing after the port is now read as a proxy; anything with a path stays
  a subscription.

## 0.11.1 — detailed logs, a kill switch that never pretends

- **Verbose log** (Logs → “every connection”, off by default): every connection is written — app, destination,
  rule, route (direct / node / engine), how long it lasted, traffic, how it ended. Without it, failures are still
  logged: a connection that got nothing back leaves one warning per host and error a minute.
- **WebRTC in the log**: what the protection does with each STUN server (sent through the node, blocked because
  no node is active, or — with the protection off — sent direct), once a minute per server. At connect the log
  says whether the protection applies at all: it works only in TUN mode; with a proxy, browsers send WebRTC
  past Mosaic.
- **Session summary** at every connect: mode, TUN stack, node, kill switch, WebRTC and DNS protection, QUIC,
  LAN, final route, DNS servers, rules.
- **Kill switch, fail-closed on Linux**: with the sing-box adapter it cannot block anything, so Mosaic no longer
  connects with it on (before, it silently did nothing); use the Mosaic TUN implementation, or turn it off.
  In proxy modes the log says it is not active.
- **Kill switch, checked**: after the native TUN is up the routing table itself is checked (IPv4 into the tunnel,
  IPv6 when the system has IPv6 internet) — if traffic would go around the tunnel, there is no connection, and
  the routing table goes to the log. At start Mosaic says whether a block from the last session is really in
  force, and warns if it is gone (after a reboot) or incomplete.
- **TUN helper**: SIGTERM / SIGINT / SIGHUP (`pkill`, a closed terminal, logging out) are handled like Mosaic
  dying — the kill switch holds, otherwise everything is cleaned up. What it did at the end is written to
  `logs/mosaic.log` even when Mosaic is already gone.
- **Leftovers**: a blocking interface from an earlier session is removed when the new connection does not use
  Mosaic's TUN (system proxy, sing-box adapter) — before, direct traffic and WebRTC calls stayed broken in
  those modes. A leftover interface without the kill switch is removed at start.
- **Less GPU and memory (Windows)**: the connected mosaic no longer animates `filter`/`box-shadow` (16 tiles
  repainted 60 times a second) — only the opacity of a pre-drawn glow breathes, which the GPU blends without
  repainting (main-thread work on Home: about 25× less). The traffic chart re-allocated its canvas every second
  at 125 % / 150 % display scaling; fixed. Minimized, the page stops all animations and redraws and polls
  every 5 s.
- **Nothing of the window in the tray**: closing to the tray now destroys the window together with its WebView2
  (Windows) / WebKitGTK (Linux) processes — before, a hidden window kept hundreds of MB and the GPU process
  busy. The tray icon builds it again (same place and size, the same screen if it was closed within 30 minutes).
  Autostart with `--minimized` creates no window at all. The VPN does not depend on the window.
- **Diagnostic report**: kill switch state and the routing table (`ip route`, `ip -6 route`, `ip rule`, links) on
  Linux, the recent failed connections, and the log with connection lines capped so they do not push out the
  rest. Public IPv6 addresses are now hidden as well.

## 0.11 — kill switch, grouped connections, diagnostics

- **Kill switch** (Settings → TUN, off by default). If the tunnel goes down without you disconnecting —
  Mosaic crashed or was killed, a reconnect after a change failed — traffic is blocked instead of leaking;
  the local network keeps working. Home shows “Internet blocked” with “Connect” and “Unblock”; the tray icon
  turns amber. Disconnecting or quitting lifts the block.
  * Windows: persistent firewall (WFP) filters — only Mosaic, its engines, the tunnel, loopback, LAN and DHCP
    may reach the network; they survive a crash. The uninstaller lifts them (`mosaic.exe --unblock`).
  * Linux (native TUN stack): the TUN interface and its routes stay when Mosaic dies, so all traffic goes
    into a tunnel nobody reads; reconnects take the interface over without a gap.
  * Android: the system's own “Always-on VPN” + “Block connections without VPN”; Settings shows whether it is
    on and opens the VPN settings.
- **Grouped connections**: by app, domain, rule or outbound. Groups show the count, active and failed
  connections, traffic and their top domains/apps; unfold for details, select a whole group, or add it to
  the rules in one click (by app for app groups, by domain for domain groups). Phones get stacked cards.
- **Logs for diagnostics**: levels and sources (hub, tun, Xray, sing-box, check, killswitch…), search, filters
  “warnings” / “errors” with counters, local time. The log is also written to `logs/mosaic.log` in the data
  folder (rotated, 3 × 2 MiB), panics included. **Diagnostic report**: system, status, engines, settings,
  nodes (anonymised), rule summary and the latest 1500 log lines — node names, servers, keys, links,
  subscription URLs and public IP addresses are replaced, so it can be shared. Saved to Downloads and copied
  (desktop) or sent through the share menu (Android). Settings changes and connect results are logged.
- Home shows exact byte rates (no long fractions); the Smart Connect card on Nodes is folded away behind a
  toolbar button that also shows whether it is on.

## 0.10 — honest status, new Home

- **The node is checked before Mosaic connects.** Mosaic sends a test request through the selected node
  before it switches the system proxy or TUN on. If the node does not answer in 12 s, Mosaic does not connect
  (“The server does not answer”, with “Choose another node”, “Smart Connect”, “Try again”). With Smart
  Connect it takes the fastest node that answers instead. A dead node never leaves you without internet.
- **After connecting the node keeps being checked** (every 20 s). If it stops answering, Home, the tray icon
  and the sidebar turn amber: “No connection through the server” — instead of a green “connected” that lies.
- **New Home.** The status is the centre: a mosaic of 16 tiles that assemble step by step while connecting
  (“Starting engines → Checking the node → Turning on TUN → Checking DNS”), breathe when connected (brighter
  with more traffic), turn amber when the node fails and fall apart on errors. The node card opens a quick
  switcher (search, sorted by latency, “Test all”, Auto). Respects “reduce motion”.
- **Visible reconnects.** Changing the mode, a node's engine or a setting that needs a reconnect shows
  “Reconnecting…” with the steps, then “Mode “TUN”: applied · reconnected in 1.4 s”; changes that apply live
  say “applied without reconnecting”.
- **Tray and taskbar icon by state:** grey — off, amber — connecting or no answer, colour — connected.
- **WebRTC leak protection** (Settings → TUN, on by default): in TUN mode STUN requests always go through
  the node, even for sites with a “Direct” rule, so pages cannot learn your real IP.

## 0.9.2

- Native TUN: some HTTPS sites dropped the connection right after the TLS handshake started
  (`NS_ERROR_NET_RESET`, “unexpected eof”). The stack announced no MSS, so apps sent the TLS ClientHello in
  536-byte pieces and Mosaic forwarded them one by one; some servers and SNI routers reject that. Now the
  stack announces MSS 1440 and a 64 KiB window, and the app's first TLS message is forwarded in one piece,
  exactly as with a direct connection. Also helps SNI detection when the browser bypasses Mosaic's DNS.
- The TUN journal no longer reports multicast chatter (mDNS, LLMNR, SSDP) and idle UDP flows as errors.

## 0.9.1

- Fixed “Too many open files” on Linux after some time in TUN mode: Mosaic raises its open-files limit at
  start (like Xray and sing-box do), and TCP connections are closed after 5 minutes without data
  (30 s once one side has finished), so sockets no longer pile up.

## 0.9 — subscriptions, more formats, connections → rules

- **Subscription info.** Nodes are grouped by subscription. Each group header shows the title the provider
  sends (`profile-title` / `content-disposition`), traffic used and left with a bar
  (`subscription-userinfo`), the expiry date with days left (highlighted when ≤ 3 days or expired), the last
  update and its error. Every subscription can be updated (⟳) or deleted on its own; groups collapse.
- **Import Clash / mihomo YAML and sing-box JSON.** Paste a config or add a subscription that returns one:
  `proxies:` (ss, vmess, vless incl. REALITY, trojan, hysteria2, tuic, wireguard; ws/grpc/httpupgrade/xhttp)
  and sing-box `outbounds`/`endpoints` are converted to nodes. Groups, direct/reject entries are skipped;
  unsupported types (ssr, plugins) are listed as errors.
- **Nodes:** sort as added / by latency / by name (remembered), “Test all”, search keeps working across groups.
- **Connections → rules.** Select one or many connections (checkboxes, select all, or tap a card on phones),
  or press “+” on a row, and choose what the rule matches: domain with subdomains (registrable domain,
  `bbc.co.uk` not `co.uk`), exact domain, application, IP or port. Values are deduplicated, ones already in
  rules are skipped, the list is editable; choose where to send it and whether to put it first. The rule
  applies instantly.
- **Connections table:** sort by any column (click the header; a sort menu on phones), destination shown as
  `host:port`, host only, or domain only.

## 0.8 — native TUN on Linux

- **Mosaic's own TUN stack on Linux** (Settings → TUN → “Mosaic TUN”), the same stack as on Windows and
  Android: no extra sing-box process, every rule (rules by application too) applies instantly, and
  firewalls (ufw, firewalld) do not interfere.
- How it works without root: a tiny helper, `mosaic-tun-helper` (shipped next to Mosaic), runs from a copy
  with `cap_net_admin` (granted with the usual one-time password prompt). It creates a TUN interface owned
  by you, sets the routes (0/1 + 128/1 into the tunnel, node servers around it, the system's DNS servers
  into it) and the interface DNS in systemd-resolved (`~.`), and removes everything when Mosaic disconnects,
  quits or crashes. Mosaic attaches to the interface without any privileges.
- Mosaic's own direct connections are bound to the physical interface (`SO_BINDTODEVICE`, Linux 5.7+), so
  they never loop into the tunnel; engines reach their servers by bypass routes.
- The sing-box adapter stays available as the alternative stack.
- Building locally: `cargo build --release -p mosaic-tun-helper`, then copy it to
  `app/src-tauri/binaries/mosaic-tun-helper-x86_64-unknown-linux-gnu` before `tauri build` (CI does this).

## 0.7.6

- Applying rules in TUN mode (sing-box adapter: Linux, and Windows with that stack) no longer restarts the
  tunnel: rules are swapped in the hub without dropping connections; the adapter is rebuilt only when the
  rules *by application* change.

## 0.7.5

- Windows DNS leak protection is **fail-closed**: if the filters cannot be installed, or a live check
  shows that the system DNS does not go through the tunnel (a never-seen name must resolve to a fake IP
  198.18.x.x), Mosaic does not connect and says why — instead of running with a DNS leak or no DNS.
  DNS to the TUN's own DNS address (172.19.0.2) is always allowed in addition to the TUN adapter.
- Windows TUN adds a default route on the tunnel and flushes the DNS cache, so the system DNS uses the
  tunnel's DNS server. If a name resolution policy (NRPT) sends all DNS elsewhere — Tailscale's
  “Use Tailscale DNS settings”, corporate VPNs — Mosaic names the cause instead of connecting with a leak.
- sing-box TUN adapter: if IPv6 is turned off in the system ("set ipv6 address: Element not found"),
  it is restarted with IPv4 only instead of failing.
- Native TUN (Windows, Android) logs what it sees every 5 s while traffic changes: packets in/out,
  TCP/UDP flows, DNS queries and the first errors of failed flows — to find where traffic stops.

## 0.7.4

- Linux TUN uses sing-box's gVisor stack: with the system/mixed stack, packets went through the INPUT
  firewall chain, and ufw/firewalld (enabled by default on CachyOS, Fedora and others) dropped them —
  the interface was up but nothing passed.
- Linux: a warning in Logs when Mosaic runs as root (the system proxy then applies to root, not to the
  desktop user). Run Mosaic as a normal user; TUN asks for the password itself.
- The “Install” update button works again (it failed after the confirmation dialog).
- Linux with systemd-resolved: the one-time password prompt also installs a polkit rule
  (`/etc/polkit-1/rules.d/49-mosaic.rules`, only for your user) so that connecting and switching
  nodes no longer asks “reset name resolution settings” / “flush DNS caches”. Delete the file to undo.

## 0.7.3

- Fix: 0.7.2 put an unknown `disable_color` key into sing-box configs, so sing-box (engine and TUN
  adapter) refused to start on every platform. Colours are now turned off with the `--disable-color` flag.

## 0.7.2

- Linux/Android: engines and the TUN adapter are stopped with SIGTERM first (SIGKILL after 3 s), so
  sing-box removes its routes and `ip rule` entries (table 2022, priorities 9000–9010) on disconnect.
- Note: DPI-bypass tools that rewrite outgoing packets (zapret, GoodbyeDPI…) can break connections to
  proxy servers; exclude the node servers from them or turn them off while Mosaic is connected.

## 0.7.1

- Linux TUN: node servers are now routed around the TUN (`route_exclude_address`) and engines get
  their servers as IP addresses — engine traffic could loop back into the tunnel (seen as
  `172.19.0.1 → server: connection reset` and zero download).
- Linux TUN: the capability is set on a separate copy (`~/.config/mosaic/bin/sing-box-tun`), not on the
  engine itself; a copy left with the capability by 0.7.0 is replaced automatically.
- Cleaner logs: no Xray access log, no colour codes from sing-box.

## 0.7 — Linux

- **Packages:** `.deb` (Debian, Ubuntu, Mint…), `.rpm` (Fedora, openSUSE…) and a portable `.AppImage`,
  x86_64, built by `.github/workflows/linux.yml`; engines bundled.
- **System proxy** on GNOME-based desktops (gsettings) and KDE Plasma (kioslaverc). Elsewhere use
  the Proxy mode and set 127.0.0.1:7890 in apps.
- CI and releases build only the app; the console client (`crates/mosaic-cli`) stays for development
  (`cargo run -p mosaic-cli`).
- **TUN** through the sing-box adapter, without running Mosaic as root: the first time, Mosaic asks
  for your password once (polkit) and gives its own copy of sing-box the `cap_net_admin` capability.
  Needs `setcap` (libcap2-bin / libcap) and `pkexec` (polkit) — present on regular desktops.
- Engines are copied from the package to `~/.config/mosaic/bin` (executable, can carry the capability);
  engine updates work on Linux too (tar.gz).
- **Rules by application** in system-proxy and proxy modes (owner from /proc), by program name
  (`telegram-desktop`, `firefox`); in TUN the rules are passed to sing-box as on Windows.
- Autostart (`~/.config/autostart/mosaic.desktop`), tray, single instance (a socket in `$XDG_RUNTIME_DIR`).
- The update banner opens the release page (no installer to run on Linux).

**Testing on a Windows PC:** Windows 11 runs Linux GUI apps in WSL2 (WSLg): `wsl --install -d Ubuntu`, then in
Ubuntu `sudo apt install ./Mosaic_0.7.0_amd64.deb` (copy the file from `/mnt/c/Users/<you>/Downloads`) and
run `mosaic`. System proxy has no effect there (no GNOME session) — use Proxy mode or TUN (TUN in WSL changes
only the WSL network). A VirtualBox VM with Ubuntu desktop gives the full picture.

## 0.6.1

- Android: the app picker opens at once and loads icons lazily (served by the app, not passed through
  the bridge) — it froze on phones with many apps.
- Android: **rules by app** work in VPN mode — rule type “App (package)”, e.g. `org.telegram.messenger → node X`.
  The owner of each connection comes from Android (`getConnectionOwnerUid`, Android 10+); the Connections
  tab shows the package name.
- Android: in-app update check and banner removed (new versions come as an APK).

## 0.6

- **Android — which apps use the VPN** (Settings → Apps): all apps, all except the chosen ones, or only
  the chosen ones; app picker with icons and search.
- **Android — Quick Settings tile:** connect/disconnect from the notification shade.
- **Connect automatically** on Android: when the phone starts and when Mosaic is opened. Android's own
  “Always-on VPN” (system VPN settings) is supported: the system starts Mosaic itself.
- **Import from the clipboard** on Android and **QR code scanning** (Nodes → Import).
- **Two latency numbers:** round trip through the node (comparable with “ping” in speed tests) and, smaller,
  the time a new connection takes (handshakes with the node included). Smart Connect still compares new-connection times.

## 0.5.1

- Deleting a subscription works again: confirmations are now Mosaic's own dialogs (the system
  `confirm()` is silently refused by Android's WebView and is unreliable in embedded web views).
- Phones: nodes, rules and connections are laid out as cards so every property is visible.
- Android wording (no mentions of Windows or administrator rights).

## 0.5 — Android (first version)

- **Android app** (arm64, Android 8+): the same interface as on the desktop, adapted to phones
  (bottom navigation), and the same Rust core (`crates/mosaic-android`, a JNI library).
- **VPN mode:** Android's VpnService creates the interface, Mosaic's own TCP/IP stack (the native TUN
  from Windows) runs on it with fake-IP DNS, sniffing and all rules. Mosaic excludes itself from the
  VPN, so engines and direct connections never loop back into the tunnel.
- **Proxy mode:** only the local SOCKS5/HTTP proxy (127.0.0.1:7890, or the LAN with “allow devices”).
- Xray and sing-box run as on the desktop (Android builds, packaged as `libxray.so` / `libsingbox.so`).
  Node servers are resolved by Mosaic and passed to the engines as IPs (Go cannot use Android's DNS).
- A notification with “Disconnect” keeps the connection alive when the app is closed.
- Engines are updated together with the app on Android (the system does not allow running downloaded files).
- Desktop: “Restore bundled versions” is shown only when updated engines are installed.

Not in this version yet: x86_64/armv7 builds, in-app APK updates
(the banner opens the release page).

## 0.4

- **Installer (Windows):** `Mosaic_<version>_x64-setup.exe` (NSIS, per-user install, no admin needed to
  install, English/Russian). Engines are bundled. A portable zip is published next to it.
- **Engine updates** (Engines → “Check for updates”): downloads the latest Xray / sing-box release from
  GitHub, **verifies its SHA-256**, unpacks it into a staging folder, runs `version`, then swaps it in and
  reconnects. If anything fails, the previous engine is restored automatically. Updated engines live in
  `%APPDATA%\Mosaic\engines` and take priority over the bundled ones; “Restore bundled versions” removes them.
- **Mosaic updates:** checked once a day (Settings → General, can be turned off). A banner offers
  “Install”: the installer is downloaded, its checksum verified, and it runs after Mosaic closes.
  Nothing is installed without your click.
- Native TUN is part of the regular build now.

## 0.2

- **UDP through the hub** (SOCKS5 UDP ASSOCIATE): UDP follows the same rules as TCP.
  In TUN mode, switching nodes is now instant and no longer restarts the TUN adapter.
- **GeoIP / Geosite rules** using the standard `geoip.dat` / `geosite.dat`
  (read by a built-in parser, only the codes your rules use are loaded).
- **Country-neutral presets:** “My country direct” for any country (its domain zone
  + GeoIP), “Block ads” (`geosite:category-ads-all`).
- **IP rules for domains:** optional “resolve if no domain rule matched” strategy.
- **Native TUN stack (experimental, Windows):** Mosaic’s own TUN — wintun + userspace
  TCP/IP (ipstack), built-in fake-IP DNS, TLS SNI / HTTP Host sniffing, bypass routes
  for node servers. Shipped as a separate build so it can never break the stable one.
- English/Russian UI, English core messages.
- **DNS leak protection (0.2.1, Windows):** in TUN mode Mosaic adds Windows Filtering Platform
  rules that block DNS (port 53) everywhere except the TUN interface; Mosaic and its engines are
  exempt. The WFP session is dynamic, so Windows removes the rules automatically even if Mosaic
  crashes. Toggle: Settings → “DNS leak protection”. Status is shown on the Home screen.

## 0.3

- **Smart Connect** (Nodes → switch, or tray → Nodes → Auto): keeps the fastest working node
  selected. Checks the active node every 20 s and all nodes every 3 min; switches instantly when the
  active node fails or another is clearly faster (>30 % + 50 ms). Choosing a node by hand turns it off.
- **Per-application rules:** rule type “Application (.exe)”, e.g. `qbittorrent.exe → Direct`,
  `telegram.exe → node X`. Works in system-proxy, proxy and native-TUN modes (owner of the socket
  via the Windows IP helper tables). With the sing-box TUN adapter the rules are passed into the
  adapter (targets Direct/Block/node; “Selected node” is handed to the hub).
- **Connections show the application** that opened each connection.
- **Scheduled subscription refresh:** every 6/12/24 h (Settings → Advanced), also checked at start.
- **Single instance:** launching Mosaic again just opens the running window.

## 0.2.3

- **Three modes:** System proxy · Proxy (local proxy only, Windows settings untouched) · TUN.
- **Allow devices in the local network:** phones/TVs can use this PC as a SOCKS5/HTTP proxy
  (the Home screen shows the address). No password — trusted networks only.
- **Mode on start:** last used / system proxy / proxy / TUN (TUN without admin rights falls back
  to the system proxy).
- **Settings reorganised** into General · Local proxy · TUN mode · DNS · Advanced, each option
  with a plain-language description.

## 0.2.2

- **DNS through the tunnel:** in native TUN, MX/TXT/SRV/PTR… queries are forwarded to the remote DNS
  (default 1.1.1.1, Settings → Remote DNS) through the active node; AAAA/HTTPS/SVCB stay empty so
  apps keep using fake-IP routing. The sing-box adapter uses the same remote DNS.
- **GeoIP resolution choice:** Settings → “Where to resolve names for GeoIP / IP rules”:
  through the VPN (private, default) or locally (more accurate GeoIP).
- **Tray:** open, connect/disconnect, switch node, quit. Double-click opens the window; closing the
  window keeps Mosaic in the tray (Settings → Application).
- **Autostart** (minimized to the tray) and **auto-connect**. Turn autostart on while Mosaic runs as
  administrator: it then registers an elevated logon task, so TUN works right after logon.
  Otherwise it uses the per-user Run key (system-proxy mode only).
