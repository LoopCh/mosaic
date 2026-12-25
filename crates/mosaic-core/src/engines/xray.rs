//! IR -> Xray-core JSON.

use serde_json::{json, Value};

use super::{or_default, sni_or, Slot};
use crate::model::{Node, Protocol, Security, Transport};

pub fn supports(n: &Node) -> bool {
    match n.protocol {
        Protocol::Vless { .. } | Protocol::Vmess { .. } | Protocol::Trojan { .. } | Protocol::Shadowsocks { .. } => true,
        // Plain proxies: no transports; an HTTP proxy may sit behind TLS.
        Protocol::Socks { .. } => n.transport == Transport::Tcp && n.security == Security::None,
        Protocol::Http { .. } => n.transport == Transport::Tcp && !matches!(n.security, Security::Reality { .. }),
        _ => false,
    }
}

/// A single rejected outbound prevents Xray from opening any of its listeners.
pub fn incompatibility(n: &Node) -> Option<&'static str> {
    if matches!(n.security, Security::Tls { insecure: true, .. }) {
        return Some("Xray no longer supports allowInsecure; enable certificate verification");
    }
    if n.security == Security::None && matches!(n.protocol, Protocol::Vless { .. } | Protocol::Trojan { .. }) {
        // Check resolved addresses only. Xray has its own private domain list.
        let private = match n.server.parse::<std::net::IpAddr>().ok()?.to_canonical() {
            std::net::IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
            std::net::IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback() || ip.is_unicast_link_local(),
        };
        if !private {
            return Some("Xray requires encryption for VLESS and Trojan on public addresses");
        }
    }
    None
}

pub fn compile(slots: &[Slot]) -> Result<Value, String> {
    let mut inbounds = Vec::new();
    let mut outbounds = Vec::new();
    let mut rules = Vec::new();
    for (i, (n, port)) in slots.iter().enumerate() {
        let it = format!("in-{i}");
        let ot = format!("out-{i}");
        inbounds.push(json!({
            "tag": it.clone(),
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": true, "ip": "127.0.0.1" }
        }));
        let mut ob = outbound(n)?;
        ob["tag"] = json!(ot.clone());
        outbounds.push(ob);
        rules.push(json!({ "inboundTag": [it], "outboundTag": ot }));
    }
    outbounds.push(json!({ "tag": "direct", "protocol": "freedom" }));
    Ok(json!({
        "log": { "loglevel": "warning", "access": "none" },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": { "domainStrategy": "AsIs", "rules": rules }
    }))
}

// Xray 26.12.22 rejects the old settings.vnext and settings.servers arrays.
fn outbound(n: &Node) -> Result<Value, String> {
    let mut settings = json!({ "address": n.server, "port": n.port });
    let protocol = match &n.protocol {
        Protocol::Vless { uuid, flow } => {
            settings["id"] = json!(uuid);
            settings["encryption"] = json!("none");
            if !flow.is_empty() {
                settings["flow"] = json!(flow);
            }
            "vless"
        }
        Protocol::Vmess { uuid, cipher, .. } => {
            settings["id"] = json!(uuid);
            settings["security"] = json!(or_default(cipher, "auto"));
            "vmess"
        }
        Protocol::Trojan { password } => {
            settings["password"] = json!(password);
            "trojan"
        }
        Protocol::Shadowsocks { method, password } => {
            settings["method"] = json!(method);
            settings["password"] = json!(password);
            "shadowsocks"
        }
        Protocol::Socks { username, password } | Protocol::Http { username, password } => {
            if !username.is_empty() {
                settings["user"] = json!(username);
                settings["pass"] = json!(password);
            }
            if matches!(n.protocol, Protocol::Socks { .. }) { "socks" } else { "http" }
        }
        other => return Err(format!("Xray does not support {}", other.name())),
    };
    let stream = stream_settings(n)?;
    Ok(json!({ "protocol": protocol, "settings": settings, "streamSettings": stream }))
}

fn stream_settings(n: &Node) -> Result<Value, String> {
    let mut s = json!({});
    match &n.transport {
        Transport::Tcp => {
            s["network"] = json!("tcp");
        }
        Transport::Ws { path, host } => {
            s["network"] = json!("ws");
            s["wsSettings"] = json!({ "path": path, "host": host });
        }
        Transport::Grpc { service_name } => {
            s["network"] = json!("grpc");
            s["grpcSettings"] = json!({ "serviceName": service_name });
        }
        Transport::Httpupgrade { path, host } => {
            s["network"] = json!("httpupgrade");
            s["httpupgradeSettings"] = json!({ "path": path, "host": host });
        }
        Transport::Xhttp { path, host, mode } => {
            let mode = or_default(mode, "auto");
            s["network"] = json!("xhttp");
            s["xhttpSettings"] = json!({ "path": path, "host": host, "mode": mode });
        }
    }
    match &n.security {
        Security::None => {
            s["security"] = json!("none");
        }
        Security::Tls { sni, alpn, fingerprint, .. } => {
            let mut t = json!({ "serverName": sni_or(sni, &n.server) });
            if !alpn.is_empty() {
                t["alpn"] = json!(alpn);
            }
            if !fingerprint.is_empty() {
                t["fingerprint"] = json!(fingerprint);
            }
            s["security"] = json!("tls");
            s["tlsSettings"] = t;
        }
        Security::Reality { sni, public_key, short_id, fingerprint, spider_x } => {
            let mut r = json!({
                "serverName": sni_or(sni, &n.server),
                "fingerprint": or_default(fingerprint, "chrome"),
                "publicKey": public_key,
                "shortId": short_id
            });
            if !spider_x.is_empty() {
                r["spiderX"] = json!(spider_x);
            }
            s["security"] = json!("reality");
            s["realitySettings"] = r;
        }
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::EngineChoice;

    fn node(protocol: Protocol, security: Security) -> Node {
        Node {
            id: "n1".into(),
            name: "Test".into(),
            server: "203.0.113.7".into(),
            port: 443,
            protocol,
            transport: Transport::Tcp,
            security,
            engine: EngineChoice::Auto,
            source: None,
            link: String::new(),
        }
    }

    fn settings(n: &Node) -> Value {
        outbound(n).unwrap()["settings"].clone()
    }

    #[test]
    fn outbounds_are_flat_for_new_xray() {
        let vless = node(Protocol::Vless { uuid: "id-1".into(), flow: "xtls-rprx-vision".into() }, Security::None);
        assert_eq!(settings(&vless), json!({ "address": "203.0.113.7", "port": 443, "id": "id-1", "encryption": "none", "flow": "xtls-rprx-vision" }));

        let vmess = node(Protocol::Vmess { uuid: "id-2".into(), alter_id: 0, cipher: String::new() }, Security::None);
        assert_eq!(settings(&vmess), json!({ "address": "203.0.113.7", "port": 443, "id": "id-2", "security": "auto" }));

        let trojan = node(Protocol::Trojan { password: "pw".into() }, Security::None);
        assert_eq!(settings(&trojan), json!({ "address": "203.0.113.7", "port": 443, "password": "pw" }));

        let ss = node(Protocol::Shadowsocks { method: "aes-256-gcm".into(), password: "pw".into() }, Security::None);
        assert_eq!(settings(&ss), json!({ "address": "203.0.113.7", "port": 443, "method": "aes-256-gcm", "password": "pw" }));

        let socks = node(Protocol::Socks { username: "bob".into(), password: "secret".into() }, Security::None);
        assert_eq!(settings(&socks), json!({ "address": "203.0.113.7", "port": 443, "user": "bob", "pass": "secret" }));
        let anon = node(Protocol::Socks { username: String::new(), password: String::new() }, Security::None);
        assert_eq!(settings(&anon), json!({ "address": "203.0.113.7", "port": 443 }));
    }

    #[test]
    fn check_transport_security_before_grouping() {
        let mut n = node(Protocol::Vless { uuid: "id".into(), flow: String::new() }, Security::None);
        assert!(incompatibility(&n).is_some());
        n.server = "192.168.1.2".into();
        assert!(incompatibility(&n).is_none());
        n.security = Security::Tls { sni: "example.com".into(), alpn: vec![], fingerprint: String::new(), insecure: true };
        assert!(incompatibility(&n).is_some());
    }

    #[test]
    #[ignore = "requires the Xray binary downloaded by the packaging workflow"]
    fn bundled_xray_accepts_config() {
        use std::process::{Command, Stdio};
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let reality = Security::Reality {
            sni: "example.com".into(),
            public_key: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA".into(),
            short_id: "6ba1b2c3".into(),
            fingerprint: String::new(),
            spider_x: String::new(),
        };
        let tls = Security::Tls { sni: "example.com".into(), alpn: vec![], fingerprint: String::new(), insecure: false };
        let slots = [
            (node(Protocol::Vless { uuid: uuid.into(), flow: "xtls-rprx-vision".into() }, reality), 20001),
            (node(Protocol::Vmess { uuid: uuid.into(), alter_id: 0, cipher: "auto".into() }, Security::None), 20002),
            (node(Protocol::Trojan { password: "pw".into() }, tls), 20003),
            (node(Protocol::Shadowsocks { method: "aes-256-gcm".into(), password: "pw".into() }, Security::None), 20004),
            (node(Protocol::Socks { username: String::new(), password: String::new() }, Security::None), 20005),
            (node(Protocol::Http { username: "bob".into(), password: "pw".into() }, Security::None), 20006),
        ];
        let cfg = compile(&slots).unwrap();
        let mut child = Command::new(std::env::var_os("MOSAIC_TEST_XRAY").unwrap())
            .args(["run", "-test", "-c", "stdin:"])
            .stdin(Stdio::piped())
            .spawn().unwrap();
        serde_json::to_writer(child.stdin.take().unwrap(), &cfg).unwrap();
        assert!(child.wait().unwrap().success());
    }
}
