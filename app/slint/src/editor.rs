use super::*;
use mosaic_core::model::Protocol;
use serde_json::Value;
use slint::SharedString;
use std::{cell::RefCell, rc::Rc};

pub(super) fn bind(ui: &Dashboard, bridge: &Bridge) {
    let state = ui.global::<NodesState>();
    let editor = bridge.clone();
    state.on_open_editor(move |id| {
        if editor
            .ui
            .upgrade()
            .is_none_or(|ui| !ui.global::<NodesState>().get_edit_id().is_empty())
        {
            return;
        }
        load_profile(&editor, id.to_string(), |ui, commands, node, revision| {
            let state = ui.global::<NodesState>();
            let Some(node) = node else {
                state.set_edit_error("stale".into());
                return;
            };
            state.set_edit_name(display_name(&node.name, "").into());
            state.set_edit_host(host(&node.server).unwrap_or_default().into());
            state.set_edit_port(node.port.to_string().into());
            let fields = Fields::new(&node);
            state.set_protocol_title(node.protocol.name().to_ascii_uppercase().into());
            state.set_transport_title(node.transport.name().to_ascii_uppercase().into());
            state.set_security_title(node.security.name().to_ascii_uppercase().into());
            state.set_proxy_type(proxy_type(&node));
            if node.source.as_ref().is_some_and(|s| !s.is_empty()) {
                let sub = state
                    .get_servers()
                    .iter()
                    .find(|r| !r.header && r.id.as_str() == node.id)
                    .and_then(|r| state.get_subscriptions().row_data(r.group as usize));
                state.set_edit_subscription(sub.map_or_else(|| "•••".into(), |r| r.name));
            }
            let draft = Rc::new(RefCell::new(HashMap::new()));
            let changes = draft.clone();
            state.on_change_field(move |key, value| {
                changes
                    .borrow_mut()
                    .insert(key.to_string(), value.to_string());
            });
            let protocol = fields.keys("protocol");
            let transport = fields.keys("transport");
            let security = fields.keys("security");
            state.on_initial_field(move |key: SharedString| fields.text(&key).into());
            state.set_protocol_fields(protocol);
            state.set_transport_fields(transport);
            state.set_security_fields(security);
            let link = shareable(&node).then(|| node.link.clone());
            state.set_has_link(link.is_some());
            let ctl = commands.ctl.clone();
            let weak = ui.as_weak();
            state.on_original_link(move || {
                if let Some(value) = &link {
                    if ctl.desktop_status().is_some_and(|s| s.revision == revision) {
                        return value.as_str().into();
                    }
                }
                if let Some(ui) = weak.upgrade() {
                    ui.global::<NodesState>().set_edit_error("stale".into());
                }
                Default::default()
            });
            state.on_save_editor(move || {
                let baseline = node.clone();
                let changes = draft.borrow().clone();
                load_profile(
                    &commands,
                    node.id.clone(),
                    move |ui, commands, current, revision| {
                        let state = ui.global::<NodesState>();
                        let result = edit_profile(
                            &baseline,
                            current.as_ref(),
                            &state.get_edit_name(),
                            &state.get_edit_host(),
                            &state.get_edit_port(),
                            changes.get("sni").map(String::as_str).unwrap_or_else(|| {
                                sni(&baseline.security).and_then(host).unwrap_or_default()
                            }),
                        )
                        .and_then(|node| apply(node, &changes, state.get_proxy_type()));
                        match result {
                            Err(field) => state.set_edit_error(field.into()),
                            Ok(updated) if updated == baseline => state.invoke_close_editor(),
                            Ok(updated) => {
                                // Catch a change between the worker snapshot and this UI event.
                                if !commands
                                    .ctl
                                    .desktop_status()
                                    .is_some_and(|s| s.revision == revision)
                                {
                                    state.set_edit_error("stale".into());
                                    return;
                                }
                                commands.request(
                                    "update_node",
                                    json!({"node": updated, "revision": revision}),
                                    |ui, _| {
                                        ui.global::<NodesState>().invoke_close_editor();
                                    },
                                );
                            }
                        }
                    },
                );
            });
        });
    });
    let weak = ui.as_weak();
    state.on_close_editor(move || {
        let Some(ui) = weak.upgrade() else { return };
        let state = ui.global::<NodesState>();
        state.set_edit_id(Default::default());
        state.set_edit_error(Default::default());
        state.set_edit_name(Default::default());
        state.set_edit_host(Default::default());
        state.set_edit_port(Default::default());
        state.set_protocol_title(Default::default());
        state.set_transport_title(Default::default());
        state.set_security_title(Default::default());
        state.set_protocol_fields(Default::default());
        state.set_transport_fields(Default::default());
        state.set_security_fields(Default::default());
        state.set_edit_subscription(Default::default());
        state.set_proxy_type(-1);
        state.on_change_field(|_, _| {});
        state.on_initial_field(|_| Default::default());
        state.set_has_link(false);
        state.on_original_link(Default::default);
        state.on_save_editor(|| {});
    });
}

fn proxy_type(node: &Node) -> i32 {
    match node.protocol {
        Protocol::Socks { .. } => 0,
        Protocol::Http { .. } if matches!(node.security, Security::Tls { .. }) => 2,
        Protocol::Http { .. } => 1,
        _ => -1,
    }
}

// Only these keys can be displayed or written. Keep the order of the tagged
// enums, even when serde_json uses a sorted map. No id, source, link or engine.
const KEYS: &[&str] = &[
    "uuid",
    "flow",
    "alter_id",
    "cipher",
    "method",
    "username",
    "password",
    "obfs_password",
    "up_mbps",
    "down_mbps",
    "congestion",
    "udp_relay_mode",
    "private_key",
    "peer_public_key",
    "pre_shared_key",
    "local_address",
    "mtu",
    "reserved",
    "path",
    "host",
    "mode",
    "service_name",
    "sni",
    "alpn",
    "public_key",
    "short_id",
    "fingerprint",
    "spider_x",
    "insecure",
];

struct Fields(Value);
impl Fields {
    fn new(node: &Node) -> Self {
        Self(
            json!({"protocol": node.protocol, "transport": node.transport, "security": node.security}),
        )
    }
    fn keys(&self, group: &str) -> ModelRc<SharedString> {
        let fields = KEYS
            .iter()
            .copied()
            .filter(|k| self.0[group].get(*k).is_some())
            .map(SharedString::from)
            .collect::<Vec<_>>();
        ModelRc::new(VecModel::from(fields))
    }
    fn text(&self, key: &str) -> String {
        if !KEYS.contains(&key) {
            return String::new();
        }
        let scalar = |v: &Value| v.as_str().map_or_else(|| v.to_string(), str::to_owned);
        match self
            .0
            .as_object()
            .and_then(|o| o.values().find_map(|g| g.get(key)))
        {
            Some(Value::Array(a)) => a.iter().map(scalar).collect::<Vec<_>>().join(", "),
            Some(Value::String(s)) if key == "sni" => host(s).unwrap_or_default().into(),
            Some(v) => scalar(v),
            None => String::new(),
        }
    }
}

fn number(text: &str) -> Result<u32, &'static str> {
    let text = text.trim();
    if !text.bytes().all(|c| c.is_ascii_digit()) {
        return Err("number");
    }
    text.parse().map_err(|_| "number")
}

fn parse_field(key: &str, raw: &str) -> Result<Value, &'static str> {
    if raw.contains(char::is_control) {
        return Err("field");
    }
    let list = || raw.split(',').map(str::trim).filter(|v| !v.is_empty());
    Ok(match key {
        "insecure" => json!(raw.parse::<bool>().map_err(|_| "field")?),
        "alter_id" | "mtu" | "up_mbps" | "down_mbps" => json!(if raw.trim().is_empty() {
            0
        } else {
            number(raw)?
        }),
        "reserved" => json!(list()
            .map(|v| number(v)
                .ok()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or("reserved"))
            .collect::<Result<Vec<_>, _>>()?),
        "local_address" | "alpn" => json!(list().collect::<Vec<_>>()),
        "password" | "obfs_password" => json!(raw),
        _ => json!(raw.trim()),
    })
}

fn apply(
    mut node: Node,
    changes: &HashMap<String, String>,
    proxy: i32,
) -> Result<Node, &'static str> {
    let old_proxy = proxy_type(&node);
    let mut fields = Fields::new(&node);
    for &group in &["protocol", "transport", "security"] {
        if old_proxy >= 0 && group != "protocol" {
            continue;
        }
        for &key in KEYS {
            // Base profile validation already handled SNI. Comparing formatted
            // values also preserves lists containing commas after edit + undo.
            if key == "sni" || fields.0[group].get(key).is_none() {
                continue;
            }
            if let Some(raw) = changes.get(key) {
                if *raw != fields.text(key) {
                    fields.0[group][key] = parse_field(key, raw)?;
                }
            }
        }
    }
    if proxy != old_proxy {
        if old_proxy < 0 || !(0..=2).contains(&proxy) {
            return Err("field");
        }
        fields.0["protocol"]["type"] = json!(if proxy == 0 { "socks" } else { "http" });
        fields.0["transport"] = json!({"type":"tcp"});
        if proxy != 2 {
            fields.0["security"] = json!({"type":"none"});
        } else if !matches!(node.security, Security::Tls { .. }) {
            fields.0["security"] = json!({"type":"tls"});
        }
    }
    node.protocol = serde_json::from_value(fields.0["protocol"].take()).map_err(|_| "field")?;
    node.transport = serde_json::from_value(fields.0["transport"].take()).map_err(|_| "field")?;
    node.security = serde_json::from_value(fields.0["security"].take()).map_err(|_| "field")?;
    Ok(node)
}

#[cfg(test)]
mod tests {
    use super::super::tests::profile;
    use super::*;
    use mosaic_core::model::Transport;

    fn draft(values: &[(&str, &str)]) -> HashMap<String, String> {
        values
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn protocol_specific_fields_round_trip_and_ignore_absent_keys() {
        for (protocol, key, input, expected) in [
            (
                json!({"type":"vless","uuid":"id"}),
                "flow",
                "xtls-rprx-vision",
                json!("xtls-rprx-vision"),
            ),
            (
                json!({"type":"vmess","uuid":"id"}),
                "alter_id",
                "42",
                json!(42),
            ),
            (
                json!({"type":"shadowsocks","method":"none","password":"p"}),
                "method",
                "aes-128-gcm",
                json!("aes-128-gcm"),
            ),
            (
                json!({"type":"tuic","uuid":"id","password":"p"}),
                "udp_relay_mode",
                "native",
                json!("native"),
            ),
            (
                json!({"type":"hysteria2","password":"p"}),
                "up_mbps",
                "4294967295",
                json!(u32::MAX),
            ),
        ] {
            let mut node = profile();
            node.protocol = serde_json::from_value(protocol).unwrap();
            node.transport = Transport::Xhttp {
                path: "/".into(),
                host: "example.org".into(),
                mode: "auto".into(),
            };
            node.security = Security::Reality {
                sni: "example.org".into(),
                public_key: "pub".into(),
                short_id: "abcd".into(),
                fingerprint: "chrome".into(),
                spider_x: "/".into(),
            };
            let edits = draft(&[
                (key, input),
                ("mode", "packet-up"),
                ("short_id", "0123"),
                ("mtu", "bad"),
            ]);
            let updated = apply(node, &edits, -1).unwrap();
            let fields = Fields::new(&updated);
            assert_eq!(fields.0["protocol"][key], expected);
            assert_eq!(fields.text("mode"), "packet-up");
            assert_eq!(fields.text("short_id"), "0123");
            assert_eq!(fields.text("mtu"), "");
        }
    }

    #[test]
    fn edits_all_groups_without_exposing_or_changing_metadata() {
        let node = profile();
        let fields = Fields::new(&node);
        for k in ["type", "source", "link", "engine", "id"] {
            assert!(fields.text(k).is_empty());
        }
        let edits = draft(&[
            ("password", " new password "),
            ("path", "/ws"),
            ("host", "new.example"),
            ("alpn", "h2, http/1.1, "),
            ("insecure", "false"),
            ("source", "changed"),
            ("type", "http"),
            ("engine", "auto"),
        ]);
        let updated = apply(node.clone(), &edits, -1).unwrap();
        let mut expected = node;
        expected.protocol = Protocol::Trojan {
            password: " new password ".into(),
        };
        expected.transport = Transport::Ws {
            path: "/ws".into(),
            host: "new.example".into(),
        };
        if let Security::Tls { alpn, insecure, .. } = &mut expected.security {
            *alpn = vec!["h2".into(), "http/1.1".into()];
            *insecure = false;
        }
        assert!(updated == expected);
    }

    #[test]
    fn wireguard_lists_and_numbers_preserve_untouched_values() {
        let mut node = profile();
        node.protocol = Protocol::Wireguard {
            private_key: "  key  ".into(),
            peer_public_key: "peer".into(),
            pre_shared_key: "psk".into(),
            local_address: vec!["v4,v6".into(), "".into()],
            mtu: 1280,
            reserved: vec![0, 1, 2],
        };
        let fields = Fields::new(&node);
        let undo = draft(&[
            ("local_address", &fields.text("local_address")),
            ("private_key", "  key  "),
        ]);
        assert!(apply(node.clone(), &undo, -1).unwrap() == node);
        let changes = draft(&[
            ("reserved", "0, 127, 255"),
            ("mtu", "1450"),
            ("local_address", "10.0.0.1/32, ::1/128"),
        ]);
        let updated = apply(node, &changes, -1).unwrap();
        let p = json!(updated.protocol);
        assert_eq!(p["reserved"], json!([0, 127, 255]));
        assert_eq!(p["mtu"], 1450);
        assert_eq!(p["local_address"], json!(["10.0.0.1/32", "::1/128"]));
        assert!(p["private_key"] == "  key  ");
    }

    #[test]
    fn invalid_numbers_and_control_characters_have_constant_errors() {
        for value in [
            "+1",
            "-1",
            "4294967296",
            "NaN",
            "1.1",
            "1e2",
            "fixture-secret",
        ] {
            for k in ["alter_id", "mtu", "up_mbps", "down_mbps"] {
                assert_eq!(parse_field(k, value).err(), Some("number"));
            }
            assert_eq!(parse_field("reserved", value).err(), Some("reserved"));
        }
        assert_eq!(parse_field("reserved", "1,256").err(), Some("reserved"));
        assert_eq!(parse_field("password", "secret\n").err(), Some("field"));
        assert_eq!(parse_field("insecure", "1").err(), Some("field"));
    }

    #[test]
    fn only_proxies_can_switch_type_and_existing_https_options_survive() {
        let mut node = profile();
        assert_eq!(apply(node.clone(), &draft(&[]), 0).err(), Some("field"));
        node.protocol = Protocol::Http {
            username: "user".into(),
            password: "pass".into(),
        };
        assert!(apply(node.clone(), &draft(&[]), 2).unwrap() == node);
        let socks = apply(node, &draft(&[("username", "new")]), 0).unwrap();
        assert!(
            matches!(&socks.protocol, Protocol::Socks { username, password } if username == "new" && password == "pass")
        );
        assert_eq!(socks.security, Security::None);
        assert_eq!(socks.transport, Transport::Tcp);
        let http = apply(socks, &draft(&[]), 1).unwrap();
        assert_eq!(proxy_type(&http), 1);
        let https = apply(http, &draft(&[]), 2).unwrap();
        assert!(matches!(
            https.security,
            Security::Tls {
                insecure: false,
                ..
            }
        ));
    }
}
