//! IR -> sing-box JSON. Targets sing-box 1.12+ (new DNS server format,
//! route actions, WireGuard endpoints).

use serde_json::{json, Value};

use super::{or_default, sni_or, Slot};
use crate::model::{Node, Protocol, Security, Transport};

pub fn supports(n: &Node) -> bool {
    match n.protocol {
        Protocol::Socks { .. } => n.transport == Transport::Tcp && n.security == Security::None,
        Protocol::Http { .. } => n.transport == Transport::Tcp && !matches!(n.security, Security::Reality { .. }),
        _ => !matches!(n.transport, Transport::Xhttp { .. }),
    }
}

pub fn compile(slots: &[Slot]) -> Result<Value, String> {
    let mut inbounds = Vec::new();
    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    let mut rules = Vec::new();
    for (i, (n, port)) in slots.iter().enumerate() {
        let it = format!("in-{i}");
        let ot = format!("out-{i}");
        inbounds.push(json!({ "type": "socks", "tag": it.clone(), "listen": "127.0.0.1", "listen_port": port }));
        let mut ob = outbound(n)?;
        ob["tag"] = json!(ot.clone());
        if matches!(n.protocol, Protocol::Wireguard { .. }) {
            endpoints.push(ob);
        } else {
            outbounds.push(ob);
        }
        rules.push(json!({ "inbound": [it], "outbound": ot }));
    }
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    let mut cfg = json!({
        "log": { "level": "warn", "timestamp": false },
        "dns": { "servers": [{ "type": "local", "tag": "local" }] },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": { "rules": rules, "final": "direct", "default_domain_resolver": "local" }
    });
    if !endpoints.is_empty() {
        cfg["endpoints"] = json!(endpoints);
    }
    Ok(cfg)
}

fn tls(n: &Node, force: bool, default_alpn: &[&str]) -> Option<Value> {
    match &n.security {
        Security::None if !force => None,
        Security::None => Some(json!({ "enabled": true, "server_name": n.server, "alpn": default_alpn })),
        Security::Tls { sni, alpn, fingerprint, insecure } => {
            let mut t = json!({ "enabled": true, "server_name": sni_or(sni, &n.server), "insecure": insecure });
            if !alpn.is_empty() {
                t["alpn"] = json!(alpn);
            } else if !default_alpn.is_empty() {
                t["alpn"] = json!(default_alpn);
            }
            if !fingerprint.is_empty() {
                t["utls"] = json!({ "enabled": true, "fingerprint": fingerprint });
            }
            Some(t)
        }
        Security::Reality { sni, public_key, short_id, fingerprint, .. } => Some(json!({
            "enabled": true,
            "server_name": sni_or(sni, &n.server),
            "utls": { "enabled": true, "fingerprint": or_default(fingerprint, "chrome") },
            "reality": { "enabled": true, "public_key": public_key, "short_id": short_id }
        })),
    }
}

fn transport(n: &Node) -> Result<Option<Value>, String> {
    Ok(match &n.transport {
        Transport::Tcp => None,
        Transport::Ws { path, host } => {
            let mut t = json!({ "type": "ws", "path": path });
            if !host.is_empty() {
                t["headers"] = json!({ "Host": host });
            }
            Some(t)
        }
        Transport::Grpc { service_name } => Some(json!({ "type": "grpc", "service_name": service_name })),
        Transport::Httpupgrade { path, host } => Some(json!({ "type": "httpupgrade", "path": path, "host": host })),
        Transport::Xhttp { .. } => return Err("sing-box does not support XHTTP — use Xray".into()),
    })
}

fn outbound(n: &Node) -> Result<Value, String> {
    let mut ob = match &n.protocol {
        Protocol::Vless { uuid, flow } => {
            let mut o = json!({ "type": "vless", "server": n.server, "server_port": n.port, "uuid": uuid, "packet_encoding": "xudp" });
            if !flow.is_empty() {
                o["flow"] = json!(flow);
            }
            o
        }
        Protocol::Vmess { uuid, alter_id, cipher } => json!({
            "type": "vmess", "server": n.server, "server_port": n.port, "uuid": uuid,
            "security": or_default(cipher, "auto"), "alter_id": alter_id
        }),
        Protocol::Trojan { password } => json!({ "type": "trojan", "server": n.server, "server_port": n.port, "password": password }),
        Protocol::Shadowsocks { method, password } => json!({
            "type": "shadowsocks", "server": n.server, "server_port": n.port, "method": method, "password": password
        }),
        Protocol::Hysteria2 { password, obfs_password, up_mbps, down_mbps } => {
            let mut o = json!({ "type": "hysteria2", "server": n.server, "server_port": n.port, "password": password });
            if !obfs_password.is_empty() {
                o["obfs"] = json!({ "type": "salamander", "password": obfs_password });
            }
            if *up_mbps > 0 {
                o["up_mbps"] = json!(up_mbps);
            }
            if *down_mbps > 0 {
                o["down_mbps"] = json!(down_mbps);
            }
            o["tls"] = tls(n, true, &["h3"]).unwrap_or(Value::Null);
            return Ok(o);
        }
        Protocol::Tuic { uuid, password, congestion, udp_relay_mode } => {
            let mut o = json!({
                "type": "tuic", "server": n.server, "server_port": n.port, "uuid": uuid, "password": password,
                "congestion_control": or_default(congestion, "bbr"),
                "udp_relay_mode": or_default(udp_relay_mode, "native")
            });
            o["tls"] = tls(n, true, &["h3"]).unwrap_or(Value::Null);
            return Ok(o);
        }
        Protocol::Socks { username, password } => {
            let mut o = json!({ "type": "socks", "server": n.server, "server_port": n.port, "version": "5" });
            if !username.is_empty() {
                o["username"] = json!(username);
                o["password"] = json!(password);
            }
            o
        }
        Protocol::Http { username, password } => {
            let mut o = json!({ "type": "http", "server": n.server, "server_port": n.port });
            if !username.is_empty() {
                o["username"] = json!(username);
                o["password"] = json!(password);
            }
            o
        }
        Protocol::Wireguard { private_key, peer_public_key, pre_shared_key, local_address, mtu, reserved } => {
            let mut peer = json!({
                "address": n.server, "port": n.port, "public_key": peer_public_key,
                "allowed_ips": ["0.0.0.0/0", "::/0"]
            });
            if !pre_shared_key.is_empty() {
                peer["pre_shared_key"] = json!(pre_shared_key);
            }
            if reserved.len() == 3 {
                peer["reserved"] = json!(reserved);
            }
            let addr: Vec<String> = if local_address.is_empty() { vec!["10.0.0.2/32".into()] } else { local_address.clone() };
            let mtu = if *mtu == 0 { 1408 } else { *mtu };
            return Ok(json!({
                "type": "wireguard", "address": addr, "private_key": private_key, "mtu": mtu, "peers": [peer]
            }));
        }
    };
    if let Some(t) = tls(n, false, &[]) {
        ob["tls"] = t;
    }
    if let Some(t) = transport(n)? {
        ob["transport"] = t;
    }
    Ok(ob)
}
