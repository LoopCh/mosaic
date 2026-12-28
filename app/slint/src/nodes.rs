use crate::{Bridge, Dashboard, NodesState, ServerRow, Shell, SubscriptionRow};
use mosaic_core::{
    controller::Snapshot,
    model::{EngineChoice, EngineKind, Node, Security},
    util::fmt_utc,
};
use serde_json::json;
use slint::{ComponentHandle, Model, ModelRc, VecModel};
use std::{
    collections::{hash_map::RandomState, HashMap},
    hash::BuildHasher,
    net::{IpAddr, Ipv6Addr},
    sync::OnceLock,
};

pub fn bind(ui: &Dashboard, bridge: &Bridge) {
    let state = ui.global::<NodesState>();
    let editor = bridge.clone();
    state.on_open_editor(move |id| {
        load_profile(&editor, id.to_string(), |ui, commands, node, revision| {
            let state = ui.global::<NodesState>();
            let Some(node) = node else {
                state.set_edit_error("stale".into());
                return;
            };
            state.set_edit_name(display_name(&node.name, "").into());
            state.set_edit_host(host(&node.server).unwrap_or_default().into());
            state.set_edit_port(node.port.to_string().into());
            state.set_has_sni(sni(&node.security).is_some());
            state.set_edit_sni(
                sni(&node.security)
                    .and_then(host)
                    .unwrap_or_default()
                    .into(),
            );
            state.set_has_link(shareable(&node));
            let ctl = commands.ctl.clone();
            let weak = ui.as_weak();
            let link = shareable(&node).then(|| node.link.clone());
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
                            &state.get_edit_sni(),
                        );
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
        state.set_edit_sni(Default::default());
        state.set_has_link(false);
        state.set_has_sni(false);
        state.on_original_link(Default::default);
        state.on_save_editor(|| {});
    });
    let commands = bridge.clone();
    let weak = ui.as_weak();
    state.on_server_action(move |action, id| {
        let Some(ui) = weak.upgrade() else { return };
        let state = ui.global::<NodesState>();
        if action == "test-all" {
            if state.get_total() > 0 {
                commands.send("test_latency", json!({}));
            }
            return;
        }
        // A refresh may have removed the target while confirmation was open.
        let Some(row) = state.get_servers().iter().find(|row| row.id == id) else {
            return;
        };
        let id = id.as_str();
        match action.as_str() {
            "select" if !row.active && !row.effective.is_empty() => {
                commands.send("select_node", json!({ "id": id }));
            }
            "test" => commands.send("test_latency", json!({ "ids": [id] })),
            "delete" => commands.send("remove_node", json!({ "id": id })),
            "auto" | "xray" | "singbox"
                if action != row.engine
                    && (action == "auto"
                        || (action == "xray" && row.xray)
                        || (action == "singbox" && row.singbox)) =>
            {
                commands.send(
                    "set_node_engine",
                    json!({ "id": id, "engine": action.as_str() }),
                );
            }
            _ => {}
        }
    });

    let commands = bridge.clone();
    state.on_submit(move |action, value| {
        let text = value.trim();
        match action.as_str() {
            "import" if !text.is_empty() => commands.send("import_text", json!({ "text": text })),
            "add" if !text.is_empty() => commands.send("add_subscription", json!({ "url": text })),
            "update" => commands.send("update_subscription", json!({ "url": value.as_str() })),
            "delete" => commands.send("remove_subscription", json!({ "url": value.as_str() })),
            "update-all" => commands.send("update_subscriptions", json!({})),
            _ => {}
        }
    });
}

// Keep credentials in the Rust callback, never in the form or list model.
fn load_profile(
    bridge: &Bridge,
    id: String,
    done: impl FnOnce(&Dashboard, Bridge, Option<Node>, u64) + Send + 'static,
) {
    let Some(ui) = bridge.ui.upgrade() else {
        return;
    };
    let state = ui.global::<NodesState>();
    if id.is_empty() || state.get_checking() || ui.global::<Shell>().get_busy() {
        return;
    }
    state.set_checking(true);
    state.set_edit_error(Default::default());
    state.set_edit_id(id.as_str().into());
    let commands = bridge.clone();
    tokio::spawn(async move {
        let snap = commands.ctl.snapshot().await;
        let revision = snap.revision;
        let node = snap
            .nodes
            .into_iter()
            .find(|view| view.node.id == id)
            .map(|view| view.node);
        let weak = commands.ui.clone();
        let _ = weak.upgrade_in_event_loop(move |ui| {
            let state = ui.global::<NodesState>();
            state.set_checking(false);
            if state.get_edit_id().as_str() == id && ui.global::<Shell>().get_page() == "nodes" {
                done(&ui, commands, node, revision);
            }
        });
    });
}

fn shareable(node: &Node) -> bool {
    // HTTP(S) links can be subscription addresses. Never offer these to the clipboard.
    let Some((scheme, _)) = node.link.split_once("://") else {
        return false;
    };
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "vless"
            | "vmess"
            | "trojan"
            | "ss"
            | "hy2"
            | "hysteria2"
            | "tuic"
            | "wireguard"
            | "wg"
            | "socks"
            | "socks5"
            | "socks5h"
    ) && !node.link.contains(char::is_control)
        && !node
            .source
            .as_deref()
            .is_some_and(|url| !url.is_empty() && node.link.contains(url))
}

fn sni(security: &Security) -> Option<&str> {
    match security {
        Security::Tls { sni, .. } | Security::Reality { sni, .. } => Some(sni),
        Security::None => None,
    }
}

fn host(input: &str) -> Option<&str> {
    let value = input.trim();
    if let Some(ip) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        return ip.parse::<Ipv6Addr>().ok().map(|_| ip);
    }
    if value.parse::<IpAddr>().is_ok() {
        return Some(value);
    }
    let domain = value.strip_suffix('.').unwrap_or(value);
    (domain.len() <= 253
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_alphanumeric() || c == '-')
        }))
    .then_some(value)
}

fn edit_profile(
    original: &Node,
    current: Option<&Node>,
    name: &str,
    server: &str,
    port: &str,
    new_sni: &str,
) -> Result<Node, &'static str> {
    if current != Some(original) {
        return Err("stale");
    }
    let mut node = original.clone();
    if !name.trim().is_empty() && name != display_name(&original.name, "") {
        let name = display_name(name, "");
        if name.is_empty() {
            return Err("name");
        }
        node.name = name.to_owned();
    }
    node.server = host(server).ok_or("host")?.to_owned();
    let port = port.trim();
    if !port.bytes().all(|c| c.is_ascii_digit()) {
        return Err("port");
    }
    node.port = port.parse::<u16>().ok().filter(|p| *p != 0).ok_or("port")?;
    if let Security::Tls { sni, .. } | Security::Reality { sni, .. } = &mut node.security {
        if new_sni != host(sni).unwrap_or_default() {
            *sni = if new_sni.trim().is_empty() {
                String::new()
            } else {
                host(new_sni).ok_or("sni")?.to_owned()
            };
        }
    }
    Ok(node)
}

// Keep list delegates and scroll positions intact across unchanged snapshots.
fn replace<T: Clone + PartialEq + 'static>(
    current: ModelRc<T>,
    rows: Vec<T>,
    set: impl FnOnce(ModelRc<T>),
) {
    if current.row_count() != rows.len() || !current.iter().eq(rows.iter().cloned()) {
        set(ModelRc::new(VecModel::from(rows)));
    }
}

fn filter(ui: &Dashboard, rows: &[ServerRow], query: &str) {
    let state = ui.global::<NodesState>();
    let query = query.trim().to_lowercase();
    let (query, country_filter) = match flag(&query) {
        Some((emoji, code)) => (query.replace(emoji, " "), Some(code)),
        None => (query, None),
    };
    let query = query.trim();
    let visible = rows
        .iter()
        .filter(|row| {
            if country_filter
                .as_deref()
                .is_some_and(|code| row.code != code)
            {
                return false;
            }
            if query.is_empty() {
                return true;
            }
            let fields = format!(
                "{} {} {} {} {} {}",
                row.name,
                row.summary,
                row.engine,
                row.effective,
                row.code,
                if row.engine == "auto" { "авто" } else { "" }
            )
            .to_lowercase();
            query.split_whitespace().all(|term| fields.contains(term))
        })
        .cloned()
        .collect();
    replace(state.get_servers(), visible, |model| {
        state.set_servers(model)
    });
}

// Provider-controlled display names can themselves contain links or userinfo.
fn display_name<'a>(name: &'a str, fallback: &'a str) -> &'a str {
    let name = name.trim();
    if name.is_empty()
        || name.contains(['/', '\\', '?', '#', '@', '='])
        || name.contains(char::is_control)
    {
        fallback
    } else {
        name
    }
}

// Only adjacent regional indicators count. A host, city or plain letters
// in a profile name are not evidence of its location.
fn flag(name: &str) -> Option<(&str, String)> {
    const ISO: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ \
        BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ \
        CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ \
        EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY \
        HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ \
        LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ \
        NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA \
        RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ \
        TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW";
    let mut chars = name.char_indices();
    while let Some((start, first)) = chars.next() {
        if !matches!(first, '🇦'..='🇿') {
            continue;
        }
        if let Some((end, second @ '🇦'..='🇿')) = chars.next() {
            let letter = |c: char| char::from(b'A' + (c as u32 - '🇦' as u32) as u8);
            let code = String::from_iter([letter(first), letter(second)]);
            if ISO.split_ascii_whitespace().any(|iso| iso == code) {
                return Some((&name[start..end + second.len_utf8()], code));
            }
        }
    }
    None
}

pub(crate) fn country(name: &str) -> String {
    flag(display_name(name, ""))
        .map(|(_, code)| code)
        .unwrap_or_default()
}

pub fn refresh(ui: &Dashboard, snap: &Snapshot) {
    let state = ui.global::<NodesState>();
    state.set_total(snap.nodes.len() as i32);
    state.set_smart(snap.settings.smart_connect);
    let mut counts = HashMap::new();
    let mut rows = Vec::with_capacity(snap.nodes.len());
    for view in &snap.nodes {
        let node = &view.node;
        if let Some(source) = node.source.as_deref() {
            *counts.entry(source).or_insert(0) += 1;
        }
        let latency = view.latency.as_ref().and_then(|l| l.rtt.or(l.ms));
        let name = display_name(&node.name, "");
        let (emoji, code) = flag(name).unwrap_or_default();
        let title = name.replacen(emoji, "", 1);
        rows.push(ServerRow {
            id: node.id.as_str().into(),
            name: display_name(&title, &view.summary).into(),
            code: code.into(),
            summary: view.summary.as_str().into(),
            active: snap.selected.as_ref() == Some(&node.id),
            engine: match node.engine {
                EngineChoice::Auto => "auto",
                EngineChoice::Xray => "xray",
                EngineChoice::Singbox => "singbox",
            }
            .into(),
            effective: view
                .effective
                .map(EngineKind::label)
                .unwrap_or_default()
                .into(),
            xray: view.supported.contains(&EngineKind::Xray),
            singbox: view.supported.contains(&EngineKind::Singbox),
            latency: latency.map_or(-1, |ms| ms.min(i32::MAX as u32) as i32),
            rtt: view.latency.as_ref().is_some_and(|l| l.rtt.is_some()),
            failed: view.latency.is_some() && latency.is_none(),
        });
    }
    filter(ui, &rows, &state.get_query());
    let weak = ui.as_weak();
    state.on_search(move |query| {
        if let Some(ui) = weak.upgrade() {
            filter(&ui, &rows, &query);
        }
    });

    // Opaque, process-local identifiers survive list reordering. Never bind a
    // URL, the raw provider error, or a node's source/link to a display model.
    static KEYS: OnceLock<RandomState> = OnceLock::new();
    let keys = KEYS.get_or_init(RandomState::new);
    let mut urls = HashMap::new();
    let mut subscriptions = Vec::with_capacity(snap.subscriptions.len());
    for sub in &snap.subscriptions {
        let token = format!("{:016x}", keys.hash_one(&sub.url));
        let label = display_name(&sub.name, "•••");
        subscriptions.push(SubscriptionRow {
            token: token.as_str().into(),
            name: format!("{label}  ·  {}", &token[..6]).into(),
            count: counts.get(sub.url.as_str()).copied().unwrap_or_default(),
            updated: if sub.updated_ms == 0 {
                Default::default()
            } else {
                format!("{} UTC", fmt_utc(sub.updated_ms)[..16].replace('T', " ")).into()
            },
            warning: sub.last_error.is_some(),
        });
        urls.insert(token, sub.url.clone());
    }
    replace(state.get_subscriptions(), subscriptions, |model| {
        state.set_subscriptions(model)
    });
    let weak = ui.as_weak();
    state.on_subscription_action(move |action, token| {
        let Some(ui) = weak.upgrade() else { return };
        let state = ui.global::<NodesState>();
        if action == "update-all" && !urls.is_empty() {
            state.invoke_submit(action, Default::default());
        } else if matches!(action.as_str(), "update" | "delete") {
            if let Some(url) = urls.get(token.as_str()) {
                state.invoke_submit(action, url.as_str().into());
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use mosaic_core::model::{Protocol, Transport};

    #[test]
    fn country_uses_only_explicit_flags_in_visible_names() {
        assert_eq!(country("Paris 🇫🇷"), "FR");
        assert_eq!(country("🇿🇼 Test"), "ZW");
        for name in [
            "DE Berlin",
            "server.us",
            "🇦 🇹",
            "🇿🇿",
            "https://example.org/🇺🇸",
        ] {
            assert_eq!(country(name), "");
        }
    }

    fn profile() -> Node {
        Node {
            id: "profile-1".into(),
            name: "Primary".into(),
            server: "proxy.example".into(),
            port: 443,
            protocol: Protocol::Trojan {
                password: "fixture-password".into(),
            },
            transport: Transport::Ws {
                path: "/path".into(),
                host: "ws.example".into(),
            },
            security: Security::Tls {
                sni: "tls.example".into(),
                alpn: vec!["h2".into()],
                fingerprint: "chrome".into(),
                insecure: true,
            },
            engine: EngineChoice::Xray,
            source: Some("https://provider.example/sub?token=fixture".into()),
            link: "trojan://fixture-password@proxy.example:443".into(),
        }
    }

    #[test]
    fn tls_edit_changes_only_requested_fields_in_payload() {
        let original = profile();
        let edited = edit_profile(
            &original,
            Some(&original),
            " Backup ",
            " [2001:db8::1] ",
            "65535",
            "",
        )
        .unwrap();
        let mut expected = original.clone();
        expected.name = "Backup".into();
        expected.server = "2001:db8::1".into();
        expected.port = 65535;
        if let Security::Tls { sni, .. } = &mut expected.security {
            sni.clear();
        }
        assert!(edited == expected);
    }

    #[test]
    fn reality_edit_keeps_keys_and_plaintext_profiles_ignore_sni() {
        let mut node = profile();
        node.security = Security::Reality {
            sni: "old.example".into(),
            public_key: "fixture-key".into(),
            short_id: "abcd".into(),
            fingerprint: "chrome".into(),
            spider_x: "/start".into(),
        };
        let edited =
            edit_profile(&node, Some(&node), "", &node.server, "443", "new.example").unwrap();
        if let Security::Reality { sni, .. } = &mut node.security {
            *sni = "new.example".into();
        }
        assert!(edited == node);
        node.security = Security::None;
        assert!(sni(&node.security).is_none());
        assert!(
            edit_profile(&node, Some(&node), "", &node.server, "443", "ignored").unwrap() == node
        );
    }

    #[test]
    fn rejects_removed_replaced_or_silently_rotated_profiles() {
        let node = profile();
        let check = |current: Option<&Node>| {
            assert_eq!(
                edit_profile(&node, current, "Rename", &node.server, "443", "").err(),
                Some("stale")
            );
        };
        check(None);
        let mut newer = node.clone();
        newer.id = "profile-2".into();
        check(Some(&newer));
        newer = node.clone();
        newer.protocol = Protocol::Trojan {
            password: "changed".into(),
        };
        check(Some(&newer));
        newer = node.clone();
        newer.engine = EngineChoice::Auto;
        check(Some(&newer));
    }

    #[test]
    fn invalid_inputs_return_only_field_codes() {
        let node = profile();
        let error = |name, server, port, sni| {
            edit_profile(&node, Some(&node), name, server, port, sni).err()
        };
        for port in ["", "0", "65536", "-1", "+1", "80.0", "8 0"] {
            assert_eq!(error("", &node.server, port, ""), Some("port"));
        }
        for address in [
            "",
            "bad host",
            "user@host",
            "host:80",
            "[host]",
            "https://example.org/",
            "a..b",
        ] {
            assert_eq!(error("", address, "443", ""), Some("host"));
            assert_eq!(
                error("", &node.server, "443", address),
                (!address.is_empty()).then_some("sni")
            );
        }
        assert_eq!(error(&node.link, &node.server, "443", ""), Some("name"));
    }

    #[test]
    fn hidden_name_survives_and_subscription_urls_are_never_copy_targets() {
        let mut node = profile();
        node.name = node.source.clone().unwrap();
        assert_eq!(display_name(&node.name, ""), "");
        assert!(shareable(&node));
        assert!(
            edit_profile(&node, Some(&node), "", &node.server, "443", "tls.example").unwrap()
                == node
        );
        node.link.push_str(&node.name);
        assert!(!shareable(&node));
        node.link = node.name.clone();
        assert!(!shareable(&node));
        node.link.clear();
        assert!(!shareable(&node));
    }
}
