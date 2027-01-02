use crate::{Bridge, Dashboard, NodesState, ServerRow, Shell, SubscriptionRow};
use mosaic_core::{
    controller::Snapshot,
    model::{EngineChoice, EngineKind, Node, Security},
    util::{fmt_utc, now_ms},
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
        let visible = if action == "pick" {
            state.get_choices()
        } else {
            state.get_servers()
        };
        let Some(row) = visible.iter().find(|row| !row.header && row.id == id) else {
            return;
        };
        let id = id.as_str();
        match action.as_str() {
            "select" | "pick" if !row.active && !row.effective.is_empty() => {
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

    state.on_is_subscription(|value| is_subscription(value.trim()));
    let commands = bridge.clone();
    state.on_add_proxy(move |kind, address, port, user, password, name| {
        let address = address
            .trim()
            .split_once("://")
            .map_or(address.trim(), |(_, v)| v);
        let Some(address) = host(address.split('/').next().unwrap_or_default()) else {
            return false;
        };
        let Ok(port) = port.trim().parse::<u16>() else {
            return false;
        };
        if port == 0 {
            return false;
        }
        let address = if address.contains(':') {
            format!("[{address}]")
        } else {
            address.to_owned()
        };
        let encode = |s: &str| {
            url::form_urlencoded::byte_serialize(s.as_bytes())
                .collect::<String>()
                .replace('+', "%20")
        };
        let mut link = format!("{}://", kind.to_ascii_lowercase());
        if !user.is_empty() {
            link.push_str(&encode(&user));
            if !password.is_empty() {
                link.push(':');
                link.push_str(&encode(&password));
            }
            link.push('@');
        }
        link.push_str(&format!("{address}:{port}"));
        if !name.trim().is_empty() {
            link.push('#');
            link.push_str(&encode(name.trim()));
        }
        commands.request("import_text", json!({"text": link}), import_done);
        true
    });
    let commands = bridge.clone();
    state.on_submit(move |action, value| {
        let text = value.trim();
        match action.as_str() {
            "import" if is_subscription(text) => {
                commands.request("add_subscription", json!({ "url": text }), import_done)
            }
            "import" if !text.is_empty() => {
                commands.request("import_text", json!({ "text": text }), import_done)
            }
            "update" => commands.send("update_subscription", json!({ "url": value.as_str() })),
            "delete" => commands.send("remove_subscription", json!({ "url": value.as_str() })),
            "update-all" => commands.send("update_subscriptions", json!({})),
            _ => {}
        }
    });
}

fn import_done(ui: &Dashboard, result: serde_json::Value) {
    if ["added", "updated"]
        .iter()
        .any(|key| result[*key].as_u64().unwrap_or(0) > 0)
    {
        ui.global::<NodesState>().set_importing(false);
    }
}

// A bare HTTP(S) host with an explicit port is a proxy, even at the default port.
fn is_subscription(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once("://") else {
        return false;
    };
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
        || text.contains(char::is_whitespace)
    {
        return false;
    }
    let address = rest
        .split('#')
        .next()
        .unwrap_or_default()
        .trim_end_matches('/');
    address.contains(['/', '?'])
        || !address
            .rsplit_once(':')
            .is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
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

// Compare digit runs by magnitude, including numbers too long to parse as u64.
fn name_key(name: &str) -> String {
    let mut key = String::new();
    let mut rest = name;
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
        key.push_str(&rest[..start].to_lowercase());
        rest = &rest[start..];
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let digits = rest[..end].trim_start_matches('0');
        key.push_str(&format!("0{:020}{digits}", digits.len()));
        rest = &rest[end..];
    }
    key.push_str(&rest.to_lowercase());
    key
}

// A single virtual list keeps large subscriptions cheap, including during search.
fn filter(ui: &Dashboard, rows: &[ServerRow], query: &str) {
    let state = ui.global::<NodesState>();
    let query = query.trim().to_lowercase();
    let subs = state.get_subscriptions();
    let mut groups = vec![Vec::new(); subs.row_count() + 1];
    let mut shown = 0;
    for row in rows {
        if query.is_empty()
            || format!(
                "{} {} {} {} {}",
                row.name, row.summary, row.code, row.engine, row.effective
            )
            .to_lowercase()
            .contains(&query)
        {
            groups[row.group as usize].push(row.clone());
            shown += 1;
        }
    }
    state.set_shown(shown);
    let mut visible = Vec::new();
    for (index, mut nodes) in groups.into_iter().enumerate() {
        let sub = subs.row_data(index);
        if nodes.is_empty() && (sub.is_none() || !query.is_empty()) {
            continue;
        }
        if subs.row_count() > 0 {
            let id = sub.map_or_else(|| "manual".into(), |s| s.token);
            let open = !query.is_empty() || !state.get_collapsed().iter().any(|key| key == id);
            visible.push(ServerRow {
                header: true,
                id,
                group: index as i32,
                open,
                count: nodes.len() as i32,
                ..Default::default()
            });
            if !open {
                continue;
            }
        }
        match state.get_sort_index() {
            1 => nodes.sort_by_key(|r| (r.failed, r.latency < 0, r.latency)),
            2 => nodes.sort_by_cached_key(|r| name_key(&r.name)),
            _ => {}
        }
        visible.append(&mut nodes);
    }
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

pub(crate) fn avatar(name: &str) -> String {
    flag(name)
        .map(|(emoji, _)| emoji.to_string())
        .unwrap_or_else(|| {
            name.trim()
                .chars()
                .next()
                .unwrap_or('M')
                .to_uppercase()
                .collect()
        })
}

pub(crate) fn country(name: &str) -> String {
    flag(display_name(name, ""))
        .map(|(_, code)| code)
        .unwrap_or_default()
}

fn bytes(n: u64, ru: bool) -> String {
    let units = if ru {
        ["Б", "КБ", "МБ", "ГБ", "ТБ"]
    } else {
        ["B", "KB", "MB", "GB", "TB"]
    };
    let mut value = n as f64;
    let mut i = 0;
    while value >= 1024. && i < units.len() - 1 {
        value /= 1024.;
        i += 1;
    }
    let precision = if i == 0 || value >= 100. {
        0
    } else if value >= 10. {
        1
    } else {
        2
    };
    format!("{value:.precision$} {}", units[i])
}

pub fn refresh(ui: &Dashboard, snap: &Snapshot) {
    let state = ui.global::<NodesState>();
    let ru = ui.global::<Shell>().get_ru();
    state.set_total(snap.nodes.len() as i32);
    let groups: HashMap<_, _> = snap
        .subscriptions
        .iter()
        .enumerate()
        .map(|(i, s)| (s.url.as_str(), i))
        .collect();
    let mut rows = Vec::with_capacity(snap.nodes.len());
    for view in &snap.nodes {
        let node = &view.node;
        let connection = view.latency.as_ref().and_then(|l| l.ms);
        let latency = view.latency.as_ref().and_then(|l| l.rtt.or(l.ms));
        let name = display_name(&node.name, &view.summary);
        let summary = host(&node.server).map_or_else(
            || view.summary.clone(),
            |h| format!("{} · {h}:{}", view.summary, node.port),
        );
        rows.push(ServerRow {
            id: node.id.as_str().into(),
            name: name.into(),
            code: country(name).into(),
            group: node
                .source
                .as_deref()
                .and_then(|s| groups.get(s))
                .copied()
                .unwrap_or(snap.subscriptions.len()) as i32,
            summary: summary.into(),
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
            failed: view.latency.is_some() && connection.is_none(),
            connection: connection.map_or(-1, |ms| ms.min(i32::MAX as u32) as i32),
            ..Default::default()
        });
    }
    // Opaque, process-local identifiers survive list reordering. Never bind a
    // URL, the raw provider error, or a node's source/link to a display model.
    static KEYS: OnceLock<RandomState> = OnceLock::new();
    let keys = KEYS.get_or_init(RandomState::new);
    let mut urls = HashMap::new();
    let mut subscriptions = Vec::with_capacity(snap.subscriptions.len());
    for sub in &snap.subscriptions {
        let token = format!("{:016x}", keys.hash_one(&sub.url));
        let label = display_name(&sub.name, "•••");
        let used = sub
            .upload
            .unwrap_or(0)
            .saturating_add(sub.download.unwrap_or(0));
        let total = sub.total.unwrap_or(0);
        let expiry = sub.expire.unwrap_or(0).min(253402300799) * 1000;
        let days = expiry.saturating_sub(now_ms()).div_ceil(86_400_000) as i32;
        let date = fmt_utc(expiry);
        let updated = fmt_utc(sub.updated_ms);
        subscriptions.push(SubscriptionRow {
            token: token.as_str().into(),
            name: if label == "•••" {
                format!("{label} · {}", &token[..6]).into()
            } else {
                label.into()
            },
            updated: if sub.updated_ms == 0 {
                "—".into()
            } else if ru {
                format!(
                    "{}.{}, {} UTC",
                    &updated[8..10],
                    &updated[5..7],
                    &updated[11..16]
                )
                .into()
            } else {
                format!("{} UTC", updated[5..16].replace('T', " ")).into()
            },
            expiry: if expiry == 0 {
                Default::default()
            } else if ru {
                format!("{}.{}.{}", &date[8..10], &date[5..7], &date[..4]).into()
            } else {
                date[..10].into()
            },
            days,
            used: if used > 0 || total > 0 {
                bytes(used, ru).into()
            } else {
                Default::default()
            },
            quota: bytes(total, ru).into(),
            left: bytes(total.saturating_sub(used), ru).into(),
            percent: if total == 0 {
                -1
            } else {
                (100. * used as f64 / total as f64).round().min(100.) as i32
            },
            warning: sub.last_error.is_some(),
        });
        urls.insert(token, sub.url.clone());
    }
    replace(state.get_subscriptions(), subscriptions, |model| {
        state.set_subscriptions(model)
    });
    filter(ui, &rows, &state.get_query());
    let rows = std::rc::Rc::new(rows);
    let choices = rows.clone();
    let weak = ui.as_weak();
    state.on_find(move |query| {
        let Some(ui) = weak.upgrade() else { return };
        let query = query.trim().to_lowercase();
        let mut matches: Vec<_> = choices
            .iter()
            .filter(|row| {
                query.is_empty()
                    || row.name.to_lowercase().contains(&query)
                    || row.summary.to_lowercase().contains(&query)
            })
            .cloned()
            .collect();
        matches.sort_by_key(|row| (row.failed, row.latency < 0, row.latency));
        ui.global::<NodesState>()
            .set_choices(ModelRc::new(VecModel::from(matches)));
    });
    if state.get_picking() {
        state.invoke_find(state.get_pick_query());
    } else {
        state.set_choices(Default::default());
    }
    let weak = ui.as_weak();
    state.on_search(move |query| {
        if let Some(ui) = weak.upgrade() {
            filter(&ui, &rows, &query);
        }
    });
    let weak = ui.as_weak();
    state.on_subscription_action(move |action, token| {
        let Some(ui) = weak.upgrade() else { return };
        let state = ui.global::<NodesState>();
        if action == "toggle" {
            let mut keys: Vec<_> = state.get_collapsed().iter().collect();
            if let Some(i) = keys.iter().position(|key| *key == token) {
                keys.remove(i);
            } else {
                keys.push(token);
            }
            state.set_collapsed(ModelRc::new(VecModel::from(keys)));
            state.invoke_search(state.get_query());
        } else if action == "update-all" && !urls.is_empty() {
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
    fn subscriptions_and_proxies_share_the_import_field() {
        assert!(is_subscription("https://provider.example:443/sub?key=1"));
        assert!(is_subscription("https://provider.example"));
        assert!(!is_subscription("https://proxy.example:443/#Proxy"));
        assert!(!is_subscription("http://user:pass@[::1]:8080"));
        assert!(!is_subscription("https://a.example\nhttps://b.example"));
        assert!(!is_subscription("socks5://proxy.example:1080"));
    }

    #[test]
    fn server_names_sort_numerically() {
        assert!(name_key("Сервер 2") < name_key("сервер 10"));
        assert_eq!(name_key("DE 002"), name_key("de 2"));
    }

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
