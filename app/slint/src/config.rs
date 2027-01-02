use crate::{Bridge, ConfigOption, ConfigRule, ConfigState, Dashboard, Shell};
use mosaic_core::{
    controller::Snapshot,
    model::{Rule, RuleKind},
};
use serde_json::{json, Value};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::{collections::HashMap, net::IpAddr, rc::Rc};

fn model<T: Clone + 'static>(rows: Vec<T>) -> ModelRc<T> {
    Rc::new(VecModel::from(rows)).into()
}

pub(super) const KINDS: [RuleKind; 8] = [
    RuleKind::Domain,
    RuleKind::DomainSuffix,
    RuleKind::DomainKeyword,
    RuleKind::IpCidr,
    RuleKind::Port,
    RuleKind::Geoip,
    RuleKind::Geosite,
    RuleKind::ProcessName,
];

fn draft(state: &ConfigState<'_>) -> (Vec<Rule>, String) {
    read_rules(
        &state.get_target_ids(),
        &state.get_rules(),
        state.get_fallback(),
    )
}

fn read_rules(
    ids: &ModelRc<SharedString>,
    rows: &ModelRc<ConfigRule>,
    fallback: i32,
) -> (Vec<Rule>, String) {
    let target = |index: i32| ids.row_data(index as usize).unwrap_or_default().to_string();
    let rules = rows
        .iter()
        .map(|r| Rule {
            kind: KINDS[r.kind as usize],
            target: target(r.target),
            enabled: r.active,
            value: r.value.to_string(),
        })
        .collect();
    (rules, target(fallback))
}

#[derive(Clone)]
struct Targets {
    ids: Vec<SharedString>,
    en: Vec<SharedString>,
    ru: Vec<SharedString>,
}

impl Targets {
    fn new() -> Self {
        Self {
            ids: vec!["proxy".into(), "direct".into(), "block".into()],
            en: vec!["Proxy".into(), "Direct".into(), "Block".into()],
            ru: vec!["Прокси".into(), "Напрямую".into(), "Блокировать".into()],
        }
    }

    fn index(&mut self, id: &str) -> i32 {
        if let Some(i) = self.ids.iter().position(|v| v.as_str() == id) {
            return i as i32;
        }
        self.ids.push(id.into());
        self.en.push(format!("Missing: {id}").into());
        self.ru.push(format!("Недоступен: {id}").into());
        (self.ids.len() - 1) as i32
    }

    fn rows(&mut self, rules: &[Rule], last: &str) -> (Vec<ConfigRule>, i32) {
        let fallback = self.index(last);
        let list = rules
            .iter()
            .map(|r| ConfigRule {
                active: r.enabled,
                kind: KINDS.iter().position(|&k| k == r.kind).unwrap() as i32,
                value: r.value.as_str().into(),
                target: self.index(&r.target),
            })
            .collect::<Vec<_>>();
        (list, fallback)
    }

    fn install(self, state: &ConfigState<'_>) {
        state.set_target_ids(model(self.ids));
        state.set_targets(model(self.en));
        state.set_targets_ru(model(self.ru));
    }
}

fn refresh_rules(ui: &Dashboard, snap: &Snapshot) {
    let state = ui.global::<ConfigState>();
    let saved = (&snap.rules, &snap.settings.final_target);
    let saved_json = json!({"rules":saved.0, "final_target":saved.1}).to_string();
    if state.get_saved().as_str() != saved_json {
        state.invoke_clear_result();
        state.set_saved(saved_json.into());
    }
    // Resolve the previous indices before changing the node list. A removed node
    // remains an explicit missing target until the user chooses a replacement.
    let pending = state.get_rules_dirty().then(|| draft(&state));
    let current = pending.as_ref().map(|(r, t)| (r, t)).unwrap_or(saved);
    let mut targets = Targets::new();
    for (i, node) in snap.nodes.iter().enumerate() {
        targets.ids.push(format!("node:{}", node.node.id).into());
        let label =
            SharedString::from(format!("{} · {}", i + 1, crate::safe_name(&node.node.name)));
        targets.en.push(label.clone());
        targets.ru.push(label);
    }
    let known = targets.ids.len() as i32;
    state.set_known(known);
    state.set_geoip(snap.geoip_file.is_some());
    state.set_geosite(snap.geosite_file.is_some());
    state.set_linux(snap.platform == "linux");
    state.set_admin(snap.is_admin);
    state.set_directory(snap.data_dir.as_str().into());
    // Keep saved indices stable for Revert, including previously missing nodes.
    let (original, default_target) = targets.rows(saved.0, saved.1);
    let base = targets.clone();
    let (active, fallback) = targets.rows(current.0, current.1);
    targets.install(&state);
    state.set_rules(model(active));
    state.set_fallback(fallback);
    let baseline = (saved.0.clone(), saved.1.clone());
    let weak = ui.as_weak();
    state.on_review(move || {
        let Some(ui) = weak.upgrade() else { return };
        let state = ui.global::<ConfigState>();
        let (mut rules, last) = draft(&state);
        for rule in &mut rules {
            rule.value = rule.value.trim().into();
        }
        state.set_rules_dirty(
            last != baseline.1
                || rules.len() != baseline.0.len()
                || rules.iter().zip(&baseline.0).any(|(a, b)| {
                    a.kind != b.kind
                        || a.enabled != b.enabled
                        || a.target != b.target
                        || a.value != b.value.trim()
                }),
        );
        let ru = ui.global::<Shell>().get_ru();
        let invalid: Vec<_> = rules.iter().map(|r| !valid_rule(r)).collect();
        let notes = rule_notes(&rules, &invalid, ru);
        state.set_errors(invalid.iter().filter(|v| **v).count() as i32);
        state.set_invalid(model(invalid));
        state.set_notes(model(notes));
        state.set_missing(
            state.get_fallback() >= known
                || state
                    .get_rules()
                    .iter()
                    .any(|r| r.active && r.target >= known),
        );
    });
    state.invoke_review();
    let weak = ui.as_weak();
    state.on_reset_rules(move || {
        let Some(ui) = weak.upgrade() else { return };
        let state = ui.global::<ConfigState>();
        state.set_rules(model(original.clone()));
        state.set_fallback(default_target);
        state.set_rules_dirty(false);
        state.invoke_review();
        state.set_profile_status("".into());
        state.invoke_clear_result();
    });
    let weak = ui.as_weak();
    state.on_load_profile(move || {
        let Some(ui) = weak.upgrade() else { return };
        let state = ui.global::<ConfigState>();
        let ru = ui.global::<Shell>().get_ru();
        let (rules, last) = match decode_profile(state.get_profile().as_str(), ru) {
            Ok(profile) => profile,
            Err(message) => {
                state.set_profile_status(message.into());
                return;
            }
        };
        let mut targets = base.clone();
        let (rows, fallback) = targets.rows(&rules, &last);
        let missing = fallback >= known || rows.iter().any(|r| r.active && r.target >= known);
        targets.install(&state);
        state.set_rules(model(rows));
        state.set_fallback(fallback);
        state.invoke_rules_edited();
        state.set_profile_status(
            match (ru, missing) {
                (true, true) => "Черновик загружен. Есть недоступные серверы!",
                (false, true) => "Draft loaded. Some target nodes are missing!",
                (true, false) => "Черновик загружен. Проверьте его перед сохранением.",
                (false, false) => "Draft loaded. Review it before saving.",
            }
            .into(),
        );
    });
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum Condition {
    Name(String),
    Port(u16, u16),
    Network(u8, u8, u128),
}

fn condition(kind: RuleKind, token: &str) -> Option<Condition> {
    Some(match kind {
        RuleKind::Port => {
            let (lo, hi) = token.split_once('-').unwrap_or((token, token));
            let (lo, hi) = (lo.trim().parse().ok()?, hi.trim().parse().ok()?);
            if lo > hi {
                return None;
            }
            Condition::Port(lo, hi)
        }
        RuleKind::IpCidr => {
            let mut parts = token.splitn(2, '/');
            let (bits, ip) = match parts.next()?.trim().parse::<IpAddr>().ok()? {
                IpAddr::V4(v) => (32u8, u32::from(v) as u128),
                IpAddr::V6(v) => (128u8, u128::from(v)),
            };
            let prefix = match parts.next() {
                Some(n) => n.trim().parse::<u8>().ok()?,
                None => bits,
            };
            if prefix > bits {
                return None;
            }
            Condition::Network(
                bits,
                prefix,
                ip.checked_shr((bits - prefix).into()).unwrap_or(0),
            )
        }
        RuleKind::DomainSuffix => {
            Condition::Name(token.trim_start_matches('.').to_ascii_lowercase())
        }
        RuleKind::Geoip | RuleKind::Geosite => Condition::Name(token.into()),
        _ => Condition::Name(token.to_ascii_lowercase()),
    })
}

// Keep the first owner of each condition; only warn when all tokens are covered.
fn rule_notes(rules: &[Rule], invalid: &[bool], ru: bool) -> Vec<SharedString> {
    let mut exact = HashMap::new();
    let mut names = HashMap::new();
    let mut networks = HashMap::new();
    let mut ports = Vec::<(u16, u16, usize)>::new();
    rules
        .iter()
        .enumerate()
        .map(|(i, r)| {
            if invalid[i] {
                let empty = r.value.split(',').all(|v| v.trim().is_empty());
                return match (empty, r.kind, ru) {
                    (true, _, true) => "Введите условие правила",
                    (true, _, false) => "Enter a condition for this rule",
                    (_, RuleKind::Port, true) => "Порт 0–65535 или диапазон, например 8000-8080",
                    (_, RuleKind::Port, false) => "Use ports 0–65535 or a range such as 8000-8080",
                    (_, RuleKind::IpCidr, true) => {
                        "Укажите IPv4, IPv6 или подсеть, например 192.0.2.0/24"
                    }
                    (_, RuleKind::IpCidr, false) => {
                        "Enter IPv4, IPv6 or a subnet such as 192.0.2.0/24"
                    }
                    (_, _, true) => "Проверьте значение и маршрут",
                    _ => "Check the value and target",
                }
                .into();
            }
            if !r.enabled {
                return SharedString::default();
            }
            let kind = r.kind.label();
            let mut tokens: Vec<_> = r
                .value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .filter_map(|s| condition(r.kind, s))
                .collect();
            tokens.sort_unstable();
            tokens.dedup();
            let first = *exact
                .entry((kind, &r.target, tokens.clone()))
                .or_insert(i + 1);
            if first != i + 1 {
                return format!(
                    "{} #{first}",
                    if ru {
                        "Повтор правила"
                    } else {
                        "Duplicates rule"
                    }
                )
                .into();
            }
            let owners: Vec<Option<usize>> = tokens
                .iter()
                .map(|token| match token {
                    Condition::Port(a, b) => ports
                        .iter()
                        .find(|(lo, hi, _)| lo <= a && hi >= b)
                        .map(|p| p.2),
                    Condition::Network(bits, len, ip) => (0..=*len).find_map(|p| {
                        networks
                            .get(&(*bits, p, ip.checked_shr((*len - p).into()).unwrap_or(0)))
                            .copied()
                    }),
                    Condition::Name(name) => {
                        let mut owner = names.get(&(kind, name.clone())).copied();
                        if name.len() <= 253
                            && matches!(r.kind, RuleKind::Domain | RuleKind::DomainSuffix)
                        {
                            let mut suffix = name.as_str();
                            while owner.is_none() && !suffix.is_empty() {
                                owner = names.get(&("domain_suffix", suffix.to_owned())).copied();
                                let Some((_, rest)) = suffix.split_once('.') else {
                                    break;
                                };
                                suffix = rest;
                            }
                        }
                        owner
                    }
                })
                .collect();
            if owners.iter().all(Option::is_some) {
                if let Some(first) = owners
                    .first()
                    .copied()
                    .flatten()
                    .filter(|v| owners.iter().all(|o| *o == Some(*v)))
                {
                    return format!(
                        "{} #{first}",
                        if ru {
                            "Раньше сработает правило"
                        } else {
                            "Matched first by rule"
                        }
                    )
                    .into();
                }
                return if ru {
                    "Трафик уже охвачен правилами выше"
                } else {
                    "Earlier rules cover all this traffic"
                }
                .into();
            }
            for (token, owner) in tokens.into_iter().zip(owners) {
                if owner.is_some() {
                    continue;
                }
                match token {
                    Condition::Port(lo, hi) => ports.push((lo, hi, i + 1)),
                    Condition::Network(bits, len, n) => {
                        networks.insert((bits, len, n), i + 1);
                    }
                    Condition::Name(name) => {
                        names.insert((kind, name), i + 1);
                    }
                }
            }
            SharedString::default()
        })
        .collect()
}

fn valid_target(target: &str) -> bool {
    matches!(target, "proxy" | "direct" | "block")
        || target.strip_prefix("node:").is_some_and(|id| {
            !id.is_empty() && !id.chars().any(|c| c.is_whitespace() || c.is_control())
        })
}

pub(super) fn valid_rule(rule: &Rule) -> bool {
    if !valid_target(&rule.target) || rule.value.chars().any(char::is_control) {
        return false;
    }
    let mut parts = rule
        .value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .peekable();
    parts.peek().is_some()
        && (!rule.enabled
            || !matches!(rule.kind, RuleKind::Port | RuleKind::IpCidr)
            || parts.all(|value| condition(rule.kind, value).is_some()))
}

fn validate_rules(rules: &[Rule], last: &str, ru: bool) -> Result<(), String> {
    if !valid_target(last) {
        return Err(if ru {
            "Неверный маршрут по умолчанию"
        } else {
            "Invalid default route"
        }
        .into());
    }
    if let Some(i) = rules.iter().position(|r| !valid_rule(r)) {
        let message = if ru {
            "Проверьте значение и маршрут"
        } else {
            "Check the value and target"
        };
        return Err(format!("#{} · {message}", i + 1));
    }
    Ok(())
}

const PROFILE_BYTES: usize = 1024 * 1024;
const PROFILE_RULES: usize = 4096;

fn profile_limit(ru: bool) -> String {
    if ru {
        "Максимум 1 МиБ и 4096 правил"
    } else {
        "Limit: 1 MiB and 4096 rules"
    }
    .into()
}

fn encode_profile(mut rules: Vec<Rule>, last: &str, ru: bool) -> Result<String, String> {
    if rules.len() > PROFILE_RULES {
        return Err(profile_limit(ru));
    }
    for r in &mut rules {
        r.value = r.value.trim().to_owned();
    }
    validate_rules(&rules, last, ru)?;
    let profile = json!({
        "format": "mosaic-routing", "version": 1, "rules": rules, "final_target": last,
    });
    let text = format!("{profile:#}");
    if text.len() > PROFILE_BYTES {
        return Err(profile_limit(ru));
    }
    Ok(text)
}

fn decode_profile(text: &str, ru: bool) -> Result<(Vec<Rule>, String), String> {
    if text.len() > PROFILE_BYTES {
        return Err(profile_limit(ru));
    }
    let invalid = || {
        if ru {
            "Ожидается профиль mosaic-routing v1"
        } else {
            "Expected a mosaic-routing v1 profile"
        }
        .to_owned()
    };
    let mut data: Value = serde_json::from_str(text).map_err(|_| invalid())?;
    if data["format"] != "mosaic-routing" || data["version"] != 1 {
        return Err(invalid());
    }
    let last = data["final_target"]
        .as_str()
        .ok_or_else(invalid)?
        .to_owned();
    let items = data
        .get_mut("rules")
        .and_then(Value::as_array_mut)
        .ok_or_else(invalid)?;
    if items.len() > PROFILE_RULES {
        return Err(profile_limit(ru));
    }
    let mut rules = Vec::with_capacity(items.len());
    for (i, item) in items.iter_mut().enumerate() {
        let error = || {
            format!(
                "{} #{}",
                if ru {
                    "Неверное правило"
                } else {
                    "Invalid rule"
                },
                i + 1
            )
        };
        // The core defaults missing enabled to true, but profiles must opt in explicitly.
        if !item["enabled"].is_boolean() || !item["kind"].is_string() {
            return Err(error());
        }
        let mut rule: Rule = serde_json::from_value(item.take()).map_err(|_| error())?;
        rule.value = rule.value.trim().to_owned();
        rules.push(rule);
    }
    validate_rules(&rules, &last, ru)?;
    Ok((rules, last))
}

fn source_text(index: &str, kind: &str, value: &str, ru: bool) -> String {
    let label = match kind {
        "domain" => {
            if ru {
                "Домен"
            } else {
                "Domain"
            }
        }
        "domain_suffix" => {
            if ru {
                "Суффикс"
            } else {
                "Suffix"
            }
        }
        "domain_keyword" => {
            if ru {
                "Подстрока"
            } else {
                "Keyword"
            }
        }
        "process_name" => {
            if ru {
                "Процесс"
            } else {
                "Process"
            }
        }
        "port" => {
            if ru {
                "Порт"
            } else {
                "Port"
            }
        }
        "ip_cidr" => "IP / CIDR",
        "geoip" => "GeoIP",
        "geosite" => "GeoSite",
        _ => kind,
    };
    let short: String = value.chars().take(36).collect();
    format!(
        "{index} · {label} · {short}{}",
        if short.len() < value.len() { "…" } else { "" }
    )
}

fn recorded_route(bridge: &Bridge, id: &str, ru: bool) -> Option<String> {
    let id = id.parse::<u64>().ok()?;
    let row = bridge.ctl.connections().into_iter().find(|r| r.id == id)?;
    let source = if row.rule == "final" {
        if ru {
            "По умолчанию"
        } else {
            "Default"
        }
        .to_owned()
    } else {
        let mut parts = row.rule.splitn(3, ' ');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(i), Some(k), Some(v)) if i.starts_with('#') => source_text(i, k, v, ru),
            _ => row.rule.clone(),
        }
    };
    let target = match row.outbound.as_str() {
        "direct" if ru => "Напрямую",
        "block" if ru => "Блокировать",
        other => other,
    };
    Some(format!("{source} → {target}"))
}

fn preview_text(result: Value, rules: &Value, ru: bool) -> (String, i32) {
    let outcome = &result["outcome"];
    let matched = outcome["rule_index"].as_i64().unwrap_or(-1) as i32;
    let source = if let Some(rule) = rules.get(matched as usize) {
        source_text(
            &format!("#{}", matched + 1),
            rule["kind"].as_str().unwrap_or_default(),
            rule["value"].as_str().unwrap_or_default(),
            ru,
        )
    } else if ru {
        "По умолчанию".into()
    } else {
        "Default".into()
    };
    let target = match outcome["outbound"].as_str() {
        Some("node") => outcome["node"].as_str().unwrap_or("—"),
        Some("unavailable") => {
            if ru {
                "Блокировка: узел недоступен"
            } else {
                "Blocked: node unavailable"
            }
        }
        Some("direct") if ru => "Напрямую",
        Some("block") if ru => "Блокировать",
        Some("proxy") if ru => "Прокси",
        Some("direct") => "Direct",
        Some("block") => "Block",
        Some("proxy") => "Proxy",
        Some(other) => other,
        None => "",
    };
    let mut text = if outcome.is_null() {
        if ru {
            "Для IP-правила нужен DNS. Введите IP назначения.".into()
        } else {
            "An IP rule needs DNS. Enter the destination IP.".into()
        }
    } else {
        format!("{source} → {target}")
    };
    if result["needs_application"] == true {
        text.push_str(if ru {
            " · Процесс может изменить маршрут"
        } else {
            " · An application rule may match first"
        });
    }
    if let Some(warnings) = result["geo_warnings"].as_array() {
        for warning in warnings.iter().filter_map(Value::as_str) {
            text.push_str(" · ");
            text.push_str(warning);
        }
    }
    (text, matched)
}

type Choice = (&'static str, &'static str, &'static str);
const MODES: &[Choice] = &[
    ("system_proxy", "System proxy", "Системный прокси"),
    ("proxy", "Local proxy", "Локальный прокси"),
    ("tun", "TUN", "TUN"),
];

fn settings_rows(settings: &Value, platform: &str) -> Vec<ConfigOption> {
    let mut rows = Vec::new();
    let mut add = |key: &str, title: &str, ru: &str, choices: &[Choice]| {
        let source = &settings[key];
        let value: SharedString = match source {
            Value::String(s) => s.as_str().into(),
            _ => source.to_string().into(),
        };
        let mut keys: Vec<SharedString> = choices.iter().map(|c| c.0.into()).collect();
        let mut english: Vec<SharedString> = choices.iter().map(|c| c.1.into()).collect();
        let mut localized: Vec<SharedString> = choices.iter().map(|c| c.2.into()).collect();
        if !keys.is_empty() && !keys.contains(&value) {
            keys.push(value.clone());
            english.push(value.clone());
            localized.push(value.clone());
        }
        rows.push(ConfigOption {
            key: key.into(),
            title: title.into(),
            russian: ru.into(),
            original: value.clone(),
            toggle: source.is_boolean(),
            choice: keys.iter().position(|v| v == &value).unwrap_or(0) as i32,
            keys: model(keys),
            english: model(english),
            localized: model(localized),
            value,
        });
    };
    // Keep each section contiguous; SettingsPage labels it by its first key.
    add(
        "ui_language",
        "Interface language",
        "Язык интерфейса",
        &[
            ("auto", "Automatic", "Автоматически"),
            ("en", "English", "English"),
            ("ru", "Русский", "Русский"),
        ],
    );
    add(
        "close_to_tray",
        "Close to tray",
        "Сворачивать в трей при закрытии",
        &[],
    );
    if matches!(platform, "linux" | "windows") {
        add(
            "autostart",
            "Start at sign-in",
            "Запускать при входе в систему",
            &[],
        );
    }
    add(
        "check_updates",
        "Check for updates",
        "Проверять обновления",
        &[],
    );

    add(
        "auto_connect",
        "Connect on launch",
        "Подключаться при запуске",
        &[],
    );
    let mut startup = vec![("last", "Last used", "Последний")];
    startup.extend_from_slice(MODES);
    add(
        "startup_mode",
        "Auto-connect mode",
        "Режим автоподключения",
        &startup,
    );
    add("mode", "Connection mode", "Режим подключения", MODES);
    add("listen_port", "Proxy port", "Порт прокси", &[]);
    add(
        "allow_lan",
        "Share proxy on LAN",
        "Доступ к прокси из локальной сети",
        &[],
    );
    add(
        "lan_password",
        "LAN proxy password",
        "Пароль прокси для локальной сети",
        &[],
    );

    add("kill_switch", "Kill switch", "Аварийная блокировка", &[]);
    add(
        "webrtc_protection",
        "WebRTC leak protection",
        "Защита от утечек WebRTC",
        &[],
    );
    add("block_quic", "Block QUIC", "Блокировать QUIC", &[]);
    if matches!(platform, "windows" | "linux") {
        add(
            "dns_leak_protection",
            if platform == "linux" {
                "Verify DNS in TUN"
            } else {
                "DNS leak protection"
            },
            if platform == "linux" {
                "Проверять DNS в TUN"
            } else {
                "Защита от утечек DNS"
            },
            &[],
        );
    }
    if platform == "linux" {
        add(
            "tailscale_bypass",
            "Bypass TUN for Tailscale UDP",
            "Tailscale UDP в обход TUN",
            &[],
        );
    }
    add("remote_dns", "DNS through proxy", "DNS через прокси", &[]);
    add(
        "domain_strategy",
        "IP rules for domains",
        "IP-правила для доменов",
        &[
            ("as_is", "Don’t look up (faster)", "Не запрашивать IP"),
            (
                "ip_if_non_match",
                "Resolve if unmatched",
                "Если нет совпадений",
            ),
        ],
    );
    add(
        "ip_rule_dns",
        "DNS for IP rules",
        "DNS для IP-правил",
        &[
            ("remote", "Through proxy", "Через прокси"),
            ("local", "Local (direct)", "Локальный (напрямую)"),
        ],
    );

    add("direct_dns", "Direct DNS", "Прямой DNS", &[]);
    add(
        "sub_update_hours",
        "Subscription refresh interval",
        "Интервал обновления подписок",
        &[
            ("0", "Only manually", "Только вручную"),
            ("6", "Every 6 hours", "Каждые 6 часов"),
            ("12", "Every 12 hours", "Каждые 12 часов"),
            ("24", "Once a day", "Раз в сутки"),
        ],
    );
    add("test_url", "Latency test URL", "URL проверки задержки", &[]);
    add(
        "user_agent",
        "Subscription user agent",
        "User-Agent подписок",
        &[],
    );
    add(
        "verbose_log",
        "Log individual connections",
        "Записывать каждое соединение",
        &[],
    );
    rows
}

fn refresh_settings(ui: &Dashboard, snap: &Snapshot) {
    let state = ui.global::<ConfigState>();
    let settings = json!(snap.settings);
    let original = settings_rows(&settings, snap.platform);
    let mut rows = original.clone();
    if state.get_settings_dirty() {
        for old in state.get_options().iter().filter(|v| v.value != v.original) {
            if let Some(row) = rows.iter_mut().find(|v| v.key == old.key) {
                row.value = old.value;
                row.choice = row.keys.iter().position(|v| v == row.value).unwrap_or(0) as i32;
            }
        }
    }
    let dirty = rows.iter().any(|r| r.original != r.value);
    state.set_settings_json(settings.to_string().into());
    state.set_options(model(rows));
    state.set_settings_dirty(dirty);
    if !dirty {
        state.set_problem("".into());
    }
    let weak = ui.as_weak();
    state.on_reset_settings(move || {
        let Some(ui) = weak.upgrade() else { return };
        let state = ui.global::<ConfigState>();
        state.set_options(model(original.clone()));
        state.set_settings_dirty(false);
        state.set_problem("".into());
    });
}

fn valid_dns(value: &str) -> bool {
    // A port-zero sentinel detects the resolver's invalid-input fallback.
    let addr = mosaic_core::resolver::parse_dns_server(value, "0.0.0.0:0");
    let ip = addr.ip().to_canonical();
    addr.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
}

fn edited_settings(
    snapshot: &str,
    rows: impl Iterator<Item = ConfigOption>,
    ru: bool,
) -> Result<Value, &'static str> {
    // Start with the entire latest snapshot, including fields this UI doesn't expose.
    let mut settings: Value = serde_json::from_str(snapshot).map_err(|_| {
        if ru {
            "Нет настроек"
        } else {
            "Settings unavailable"
        }
    })?;
    for row in rows.filter(|r| r.original != r.value) {
        let value = row.value.as_str();
        settings[row.key.as_str()] = match row.key.as_str() {
            "listen_port" => json!(value
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p >= 1024)
                .ok_or(if ru {
                    "Порт: 1024–65535"
                } else {
                    "Port: 1024–65535"
                })?),
            "sub_update_hours" => json!(value.trim().parse::<u32>().map_err(|_| if ru {
                "Часы: целое число от 0"
            } else {
                "Hours: integer ≥ 0"
            })?),
            "test_url" | "user_agent" | "direct_dns" | "remote_dns" => json!(value.trim()),
            _ if row.toggle => json!(value == "true"),
            _ => json!(value),
        };
    }
    let url = settings["test_url"].as_str().unwrap_or_default();
    if !url.is_empty() && !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(if ru {
            "URL проверки: http:// или https://"
        } else {
            "Test URL: use http:// or https://"
        });
    }
    for key in ["direct_dns", "remote_dns"] {
        if !settings[key].as_str().is_some_and(valid_dns) {
            return Err(match (key, ru) {
                ("direct_dns", true) => "Прямой DNS: IP или IP:порт",
                ("direct_dns", false) => "Direct DNS: IP or IP:port",
                (_, true) => "DNS через прокси: IP или IP:порт",
                (_, false) => "Proxy DNS: IP or IP:port",
            });
        }
    }
    if settings["allow_lan"] == true {
        let password = settings["lan_password"].as_str().unwrap_or_default();
        if !(12..=255).contains(&password.len()) || !password.bytes().all(|c| c.is_ascii_graphic())
        {
            return Err(if ru {
                "LAN: 12–255 ASCII без пробелов"
            } else {
                "LAN: 12–255 ASCII, no spaces"
            });
        }
    }
    Ok(settings)
}

// Region list from app/ui/i18n.js, display names from ICU (English / Russian).
const COUNTRIES: &str = "AD|Andorra|Андорра
AE|United Arab Emirates|ОАЭ
AF|Afghanistan|Афганистан
AG|Antigua & Barbuda|Антигуа и Барбуда
AI|Anguilla|Ангилья
AL|Albania|Албания
AM|Armenia|Армения
AO|Angola|Ангола
AR|Argentina|Аргентина
AS|American Samoa|Американское Самоа
AT|Austria|Австрия
AU|Australia|Австралия
AW|Aruba|Аруба
AX|Åland Islands|Аландские о-ва
AZ|Azerbaijan|Азербайджан
BA|Bosnia & Herzegovina|Босния и Герцеговина
BB|Barbados|Барбадос
BD|Bangladesh|Бангладеш
BE|Belgium|Бельгия
BF|Burkina Faso|Буркина-Фасо
BG|Bulgaria|Болгария
BH|Bahrain|Бахрейн
BI|Burundi|Бурунди
BJ|Benin|Бенин
BL|St. Barthélemy|Сен-Бартелеми
BM|Bermuda|Бермудские о-ва
BN|Brunei|Бруней
BO|Bolivia|Боливия
BQ|Caribbean Netherlands|Бонэйр, Синт-Эстатиус и Саба
BR|Brazil|Бразилия
BS|Bahamas|Багамы
BT|Bhutan|Бутан
BW|Botswana|Ботсвана
BY|Belarus|Беларусь
BZ|Belize|Белиз
CA|Canada|Канада
CD|Congo - Kinshasa|Конго - Киншаса
CF|Central African Republic|Центрально-Африканская Республика
CG|Congo - Brazzaville|Конго - Браззавиль
CH|Switzerland|Швейцария
CI|Côte d’Ivoire|Кот-д’Ивуар
CK|Cook Islands|о-ва Кука
CL|Chile|Чили
CM|Cameroon|Камерун
CN|China|Китай
CO|Colombia|Колумбия
CR|Costa Rica|Коста-Рика
CU|Cuba|Куба
CV|Cape Verde|Кабо-Верде
CW|Curaçao|Кюрасао
CY|Cyprus|Кипр
CZ|Czechia|Чехия
DE|Germany|Германия
DJ|Djibouti|Джибути
DK|Denmark|Дания
DM|Dominica|Доминика
DO|Dominican Republic|Доминиканская Республика
DZ|Algeria|Алжир
EC|Ecuador|Эквадор
EE|Estonia|Эстония
EG|Egypt|Египет
ER|Eritrea|Эритрея
ES|Spain|Испания
ET|Ethiopia|Эфиопия
FI|Finland|Финляндия
FJ|Fiji|Фиджи
FK|Falkland Islands|Фолклендские о-ва
FM|Micronesia|Федеративные Штаты Микронезии
FO|Faroe Islands|Фарерские о-ва
FR|France|Франция
GA|Gabon|Габон
GB|United Kingdom|Великобритания
GD|Grenada|Гренада
GE|Georgia|Грузия
GF|French Guiana|Французская Гвиана
GG|Guernsey|Гернси
GH|Ghana|Гана
GI|Gibraltar|Гибралтар
GL|Greenland|Гренландия
GM|Gambia|Гамбия
GN|Guinea|Гвинея
GP|Guadeloupe|Гваделупа
GQ|Equatorial Guinea|Экваториальная Гвинея
GR|Greece|Греция
GT|Guatemala|Гватемала
GU|Guam|Гуам
GW|Guinea-Bissau|Гвинея-Бисау
GY|Guyana|Гайана
HK|Hong Kong SAR China|Гонконг (САР)
HN|Honduras|Гондурас
HR|Croatia|Хорватия
HT|Haiti|Гаити
HU|Hungary|Венгрия
ID|Indonesia|Индонезия
IE|Ireland|Ирландия
IL|Israel|Израиль
IM|Isle of Man|о-в Мэн
IN|India|Индия
IQ|Iraq|Ирак
IR|Iran|Иран
IS|Iceland|Исландия
IT|Italy|Италия
JE|Jersey|Джерси
JM|Jamaica|Ямайка
JO|Jordan|Иордания
JP|Japan|Япония
KE|Kenya|Кения
KG|Kyrgyzstan|Киргизия
KH|Cambodia|Камбоджа
KI|Kiribati|Кирибати
KM|Comoros|Коморы
KN|St. Kitts & Nevis|Сент-Китс и Невис
KP|North Korea|КНДР
KR|South Korea|Республика Корея
KW|Kuwait|Кувейт
KY|Cayman Islands|о-ва Кайман
KZ|Kazakhstan|Казахстан
LA|Laos|Лаос
LB|Lebanon|Ливан
LC|St. Lucia|Сент-Люсия
LI|Liechtenstein|Лихтенштейн
LK|Sri Lanka|Шри-Ланка
LR|Liberia|Либерия
LS|Lesotho|Лесото
LT|Lithuania|Литва
LU|Luxembourg|Люксембург
LV|Latvia|Латвия
LY|Libya|Ливия
MA|Morocco|Марокко
MC|Monaco|Монако
MD|Moldova|Молдова
ME|Montenegro|Черногория
MF|St. Martin|Сен-Мартен
MG|Madagascar|Мадагаскар
MH|Marshall Islands|Маршалловы о-ва
MK|North Macedonia|Северная Македония
ML|Mali|Мали
MM|Myanmar (Burma)|Мьянма (Бирма)
MN|Mongolia|Монголия
MO|Macao SAR China|Макао (САР)
MP|Northern Mariana Islands|Северные Марианские о-ва
MQ|Martinique|Мартиника
MR|Mauritania|Мавритания
MS|Montserrat|Монтсеррат
MT|Malta|Мальта
MU|Mauritius|Маврикий
MV|Maldives|Мальдивы
MW|Malawi|Малави
MX|Mexico|Мексика
MY|Malaysia|Малайзия
MZ|Mozambique|Мозамбик
NA|Namibia|Намибия
NC|New Caledonia|Новая Каледония
NE|Niger|Нигер
NF|Norfolk Island|о-в Норфолк
NG|Nigeria|Нигерия
NI|Nicaragua|Никарагуа
NL|Netherlands|Нидерланды
NO|Norway|Норвегия
NP|Nepal|Непал
NR|Nauru|Науру
NU|Niue|Ниуэ
NZ|New Zealand|Новая Зеландия
OM|Oman|Оман
PA|Panama|Панама
PE|Peru|Перу
PF|French Polynesia|Французская Полинезия
PG|Papua New Guinea|Папуа — Новая Гвинея
PH|Philippines|Филиппины
PK|Pakistan|Пакистан
PL|Poland|Польша
PM|St. Pierre & Miquelon|Сен-Пьер и Микелон
PR|Puerto Rico|Пуэрто-Рико
PS|Palestinian Territories|Палестинские территории
PT|Portugal|Португалия
PW|Palau|Палау
PY|Paraguay|Парагвай
QA|Qatar|Катар
RE|Réunion|Реюньон
RO|Romania|Румыния
RS|Serbia|Сербия
RU|Russia|Россия
RW|Rwanda|Руанда
SA|Saudi Arabia|Саудовская Аравия
SB|Solomon Islands|Соломоновы о-ва
SC|Seychelles|Сейшельские о-ва
SD|Sudan|Судан
SE|Sweden|Швеция
SG|Singapore|Сингапур
SI|Slovenia|Словения
SK|Slovakia|Словакия
SL|Sierra Leone|Сьерра-Леоне
SM|San Marino|Сан-Марино
SN|Senegal|Сенегал
SO|Somalia|Сомали
SR|Suriname|Суринам
SS|South Sudan|Южный Судан
ST|São Tomé & Príncipe|Сан-Томе и Принсипи
SV|El Salvador|Сальвадор
SX|Sint Maarten|Синт-Мартен
SY|Syria|Сирия
SZ|Eswatini|Эсватини
TC|Turks & Caicos Islands|Тёркс и Кайкос
TD|Chad|Чад
TG|Togo|Того
TH|Thailand|Таиланд
TJ|Tajikistan|Таджикистан
TK|Tokelau|Токелау
TL|Timor-Leste|Восточный Тимор
TM|Turkmenistan|Туркменистан
TN|Tunisia|Тунис
TO|Tonga|Тонга
TR|Türkiye|Турция
TT|Trinidad & Tobago|Тринидад и Тобаго
TV|Tuvalu|Тувалу
TW|Taiwan|Тайвань
TZ|Tanzania|Танзания
UA|Ukraine|Украина
UG|Uganda|Уганда
US|United States|Соединенные Штаты
UY|Uruguay|Уругвай
UZ|Uzbekistan|Узбекистан
VA|Vatican City|Ватикан
VC|St. Vincent & Grenadines|Сент-Винсент и Гренадины
VE|Venezuela|Венесуэла
VG|British Virgin Islands|Виргинские о-ва (Великобритания)
VI|U.S. Virgin Islands|Виргинские о-ва (США)
VN|Vietnam|Вьетнам
VU|Vanuatu|Вануату
WF|Wallis & Futuna|Уоллис и Футуна
WS|Samoa|Самоа
XK|Kosovo|Косово
YE|Yemen|Йемен
YT|Mayotte|Майотта
ZA|South Africa|Южно-Африканская Республика
ZM|Zambia|Замбия
ZW|Zimbabwe|Зимбабве";

fn countries(ru: bool) -> Vec<SharedString> {
    let mut labels: Vec<_> = COUNTRIES
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('|');
            let code = fields.next()?;
            let label = fields.nth(usize::from(ru))?;
            Some(format!("{label} ({code})"))
        })
        .collect();
    labels.sort_by_cached_key(|s| s.to_lowercase());
    labels.into_iter().map(Into::into).collect()
}

pub fn bind(ui: &Dashboard, bridge: &Bridge) {
    let state = ui.global::<ConfigState>();
    let region = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(|key| std::env::var(key).ok())
        .find_map(|s| {
            s.split(['_', '-'])
                .nth(1)?
                .split(['.', '@'])
                .next()
                .map(str::to_ascii_uppercase)
        });
    let en = countries(false);
    let ru = countries(true);
    let initial = |list: &[SharedString]| {
        let suffix = format!("({})", region.as_deref().unwrap_or(""));
        list.iter().position(|v| v.ends_with(&suffix)).unwrap_or(0) as i32
    };
    state.set_country(initial(&en));
    state.set_country_ru(initial(&ru));
    state.set_countries(model(en));
    state.set_countries_ru(model(ru));
    let weak = ui.as_weak();
    state.on_review_settings(move || {
        let Some(ui) = weak.upgrade() else { return };
        let state = ui.global::<ConfigState>();
        let options = state.get_options();
        state.set_settings_dirty(options.iter().any(|r| r.value != r.original));
        let problem = edited_settings(
            state.get_settings_json().as_str(),
            options.iter(),
            ui.global::<Shell>().get_ru(),
        )
        .err();
        state.set_problem(problem.unwrap_or_default().into());
    });
    let weak = ui.as_weak();
    state.on_preset(move |name| {
        let Some(ui) = weak.upgrade() else { return };
        let state = ui.global::<ConfigState>();
        let mut rows: Vec<_> = state.get_rules().iter().collect();
        let entry = |kind, value: &str, target| ConfigRule {
            active: true,
            kind,
            value: value.into(),
            target,
        };
        let code = name
            .strip_suffix(')')
            .and_then(|s| s.rsplit_once('('))
            .map_or(name.as_str(), |(_, cc)| cc);
        match code {
            "reset" => {
                rows = Targets::new()
                    .rows(&mosaic_core::rules::default_rules(), "proxy")
                    .0;
                state.set_fallback(0);
            }
            "ads" => rows.insert(0, entry(6, "category-ads-all", 2)),
            country if country.len() == 2 && country.bytes().all(|c| c.is_ascii_alphabetic()) => {
                let cc = country.to_ascii_lowercase();
                let at = rows
                    .iter()
                    .position(|r| r.target != 1)
                    .unwrap_or(rows.len());
                rows.insert(at, entry(5, &cc, 1));
                rows.insert(at, entry(1, if cc == "gb" { "uk" } else { &cc }, 1));
            }
            _ => return,
        }
        state.set_rules(model(rows));
        state.invoke_rules_edited();
    });
    let weak = ui.as_weak();
    state.on_export_profile(move || {
        let Some(ui) = weak.upgrade() else {
            return false;
        };
        let state = ui.global::<ConfigState>();
        let ru = ui.global::<Shell>().get_ru();
        let (rules, last) = draft(&state);
        match encode_profile(rules, &last, ru) {
            Ok(text) => {
                state.set_profile(text.into());
                state.set_profile_status(
                    if ru {
                        "Профиль выделен. Если нужно, нажмите Ctrl+C."
                    } else {
                        "Profile selected. Press Ctrl+C if needed."
                    }
                    .into(),
                );
                true
            }
            Err(message) => {
                state.set_profile_status(message.into());
                false
            }
        }
    });
    let weak = ui.as_weak();
    state.on_edit_list(move |i, delta| {
        let Some(ui) = weak.upgrade() else { return };
        let state = ui.global::<ConfigState>();
        let mut rows: Vec<_> = state.get_rules().iter().collect();
        if i < 0 {
            rows.push(ConfigRule {
                active: true,
                kind: 1,
                ..Default::default()
            });
        } else if (i as usize) < rows.len() {
            if delta == 0 {
                rows.remove(i as usize);
            } else if ((i + delta) as usize) < rows.len() {
                rows.swap(i as usize, (i + delta) as usize);
            }
        }
        state.set_rules(model(rows));
        state.invoke_rules_edited();
    });
    let weak = ui.as_weak();
    let save = bridge.clone();
    state.on_save_settings(move || {
        let Some(ui) = weak.upgrade() else { return };
        let state = ui.global::<ConfigState>();
        match edited_settings(
            state.get_settings_json().as_str(),
            state.get_options().iter(),
            ui.global::<Shell>().get_ru(),
        ) {
            Ok(settings) => {
                save.request("set_settings", json!({ "settings": settings }), |ui, _| {
                    ui.global::<ConfigState>().invoke_reset_settings();
                });
            }
            Err(message) => state.set_problem(message.into()),
        }
    });
    for preview in [false, true] {
        let weak = ui.as_weak();
        let bridge = bridge.clone();
        let run = move || {
            let Some(ui) = weak.upgrade() else { return };
            let state = ui.global::<ConfigState>();
            let ru = ui.global::<Shell>().get_ru();
            state.invoke_clear_result();
            let id = ui.global::<crate::TrafficState>().get_preview_id();
            let recorded = preview
                .then(|| recorded_route(&bridge, id.as_str(), ru))
                .flatten();
            state.set_recorded(recorded.is_some());
            if let Some(live) = &recorded {
                state.set_comparison(live.as_str().into());
            }
            let (mut rules, last) = draft(&state);
            for rule in &mut rules {
                rule.value = rule.value.trim().into();
            }
            if let Err(message) = validate_rules(&rules, &last, ru) {
                state.set_result(message.into());
                return;
            }
            if !preview {
                bridge.request(
                    "set_rules",
                    json!({ "rules": rules, "finalTarget": last }),
                    |ui, _| {
                        ui.global::<ConfigState>().invoke_reset_rules();
                    },
                );
                return;
            }
            let Some(port) = state
                .get_port()
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
            else {
                state.set_result(
                    if ru {
                        "Порт: 1–65535"
                    } else {
                        "Port: 1–65535"
                    }
                    .into(),
                );
                return;
            };
            let request = json!({
                "host": state.get_host().trim(), "port": port,
                "application": state.get_application().trim(),
                "rules": rules, "final_target": last,
            });
            let saved = serde_json::from_str::<Value>(state.get_saved().as_str()).ok();
            let next = bridge.clone();
            bridge.request(
                "preview_route",
                json!({ "request": request }),
                move |ui, value| {
                    let state = ui.global::<ConfigState>();
                    let (text, matched) = preview_text(value, &request["rules"], ru);
                    state.set_matched(matched);
                    state.set_recorded(recorded.is_some());
                    if let Some(live) = recorded {
                        state.set_comparison(live.into());
                    } else if let Some(saved) = saved {
                        if !state.get_rules_dirty() {
                            state.set_comparison(text.as_str().into());
                        } else {
                            let mut baseline = request;
                            baseline["rules"] = saved["rules"].clone();
                            baseline["final_target"] = saved["final_target"].clone();
                            next.request(
                                "preview_route",
                                json!({"request": baseline}),
                                move |ui, value| {
                                    let state = ui.global::<ConfigState>();
                                    if !state.get_result().is_empty() {
                                        state.set_comparison(
                                            preview_text(value, &baseline["rules"], ru).0.into(),
                                        );
                                    }
                                },
                            );
                        }
                    }
                    state.set_result(text.into());
                },
            );
        };
        if preview {
            state.on_preview(run);
        } else {
            state.on_save_rules(run);
        }
    }
}

pub fn refresh(ui: &Dashboard, snap: &Snapshot) {
    refresh_rules(ui, snap);
    refresh_settings(ui, snap);
}

#[cfg(test)]
mod tests {
    use super::*;
    use mosaic_core::model::Settings;

    #[test]
    fn warnings_respect_order_enabled_state_and_full_coverage() {
        let rules: Vec<_> = [
            (RuleKind::DomainSuffix, ".Example.org", true),
            (RuleKind::Domain, "a.example.org", true),
            (RuleKind::DomainSuffix, "example.ORG", true),
            (RuleKind::Port, "80-90", false),
            (RuleKind::Port, "81", true),
            (RuleKind::Port, "81, 443", true),
            (RuleKind::Port, "443,81", true),
            (RuleKind::IpCidr, "2001:db8::/32", true),
            (RuleKind::IpCidr, "2001:db8:1::/48", true),
        ]
        .into_iter()
        .map(|(kind, value, enabled)| Rule {
            kind,
            value: value.into(),
            enabled,
            target: "direct".into(),
        })
        .collect();
        let notes = rule_notes(&rules, &[false; 9], false);
        assert_eq!(notes[1].as_str(), "Matched first by rule #1");
        assert_eq!(notes[2].as_str(), "Duplicates rule #1");
        assert!(notes[3..6].iter().all(|note| note.is_empty()));
        assert_eq!(notes[6].as_str(), "Duplicates rule #6");
        assert_eq!(notes[8].as_str(), "Matched first by rule #8");
    }

    #[test]
    fn preview_uses_the_matching_rule_set_and_handles_dns() {
        let result = json!({"outcome":{"rule_index":0,"outbound":"direct"}});
        let rules = json!([{"kind":"domain","value":"example.org"}]);
        let (text, index) = preview_text(result, &rules, false);
        assert_eq!(index, 0);
        assert_eq!(text, "#1 · Domain · example.org → Direct");
        let (text, index) = preview_text(json!({"outcome":null}), &rules, true);
        assert_eq!(index, -1);
        assert!(text.contains("DNS"));
    }

    #[test]
    fn startup_edits_preserve_latest_route_platform_and_unknown_settings() {
        let mut saved = json!(Settings::default());
        saved["ui_language"] = json!("future-locale");
        saved["apps"] = json!(["org.example.app"]);
        saved["future_option"] = json!({"enabled": true, "levels": [2, 4]});
        let mut rows = settings_rows(&saved, "linux");
        // A rules save and a network change happened since opening Settings.
        saved["final_target"] = json!("node:changed");
        saved["listen_port"] = json!(9050);
        saved["smart_connect"] = json!(true);
        let mut expected = saved.clone();
        for (key, value) in [
            ("auto_connect", json!(true)),
            ("startup_mode", json!("tun")),
            ("close_to_tray", json!(false)),
            ("autostart", json!(true)),
        ] {
            let row = rows.iter_mut().find(|r| r.key.as_str() == key).unwrap();
            row.value = value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string())
                .into();
            expected[key] = value;
        }
        let merged = edited_settings(&saved.to_string(), rows.into_iter(), false).unwrap();
        assert_eq!(merged, expected);
        serde_json::from_value::<Settings>(merged).unwrap();
    }

    #[test]
    fn dns_accepts_core_address_forms_and_rejects_fallbacks() {
        for address in ["127.0.0.1", "9.9.9.9:5353", "2606:4700::1111", "[::1]:53"] {
            assert!(valid_dns(address), "{address}");
        }
        for address in [
            "",
            "dns.example",
            "1.1.1.1:0",
            "[::1]:65536",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!valid_dns(address), "{address}");
        }
        let saved = json!(Settings::default());
        for key in ["direct_dns", "remote_dns"] {
            let mut rows = settings_rows(&saved, "windows");
            rows.iter_mut()
                .find(|r| r.key.as_str() == key)
                .unwrap()
                .value = "bad dns".into();
            assert!(edited_settings(&saved.to_string(), rows.into_iter(), false).is_err());
        }
    }

    #[test]
    fn rule_models_preserve_order_kinds_and_missing_node_ids() {
        let rules: Vec<_> = KINDS
            .iter()
            .enumerate()
            .map(|(i, &kind)| Rule {
                kind,
                value: format!("item {i}"),
                enabled: i % 2 == 0,
                target: if i == 0 { "node:removed" } else { "direct" }.into(),
            })
            .collect();
        let mut targets = Targets::new();
        let (rows, fallback) = targets.rows(&rules, "node:default");
        let (saved, last) = read_rules(&model(targets.ids), &model(rows), fallback);
        assert_eq!(saved, rules);
        assert_eq!(last, "node:default");
    }

    #[test]
    fn js_profile_round_trip_excludes_unrelated_data() {
        let input = json!({
            "format": "mosaic-routing", "version": 1, "final_target": "node:x",
            "settings": {"kill_switch": false},
            "rules": [
                {"kind":"domain_suffix","value":" example.org ","enabled":false,"target":"block"},
                {"kind":"port","value":"80, 443, 8000-8100","enabled":true,"target":"node:y"}
            ]
        });
        let (rules, last) = decode_profile(&input.to_string(), false).unwrap();
        assert!(!rules[0].enabled);
        assert_eq!(rules[0].value, "example.org");
        assert_eq!(rules[1].target, "node:y");
        assert_eq!(last, "node:x");
        let text = encode_profile(rules.clone(), &last, false).unwrap();
        assert!(!text.contains("kill_switch"));
        assert_eq!(decode_profile(&text, true).unwrap(), (rules, last));
    }

    #[test]
    fn invalid_profiles_are_rejected_as_a_whole() {
        let mut data = json!({
            "format":"mosaic-routing", "version":1, "final_target":"proxy",
            "rules":[{"kind":"domain","value":"example.org","enabled":true,"target":"block"}, null]
        });
        for invalid in [
            json!({"kind":"domain","value":"example.org","target":"proxy"}),
            json!({"kind":"domain","value":"a","enabled":true,"target":"node:bad id"}),
            json!({"kind":"unknown","value":"a","enabled":false,"target":"block"}),
            json!({"kind":"port","value":"443-80","enabled":true,"target":"direct"}),
            json!({"kind":"ip_cidr","value":"192.0.2.0/33","enabled":true,"target":"proxy"}),
            json!({"kind":"domain","value":", ,","enabled":true,"target":"direct"}),
        ] {
            data["rules"][1] = invalid;
            assert!(decode_profile(&data.to_string(), false).is_err());
        }
        data["rules"] = json!([]);
        data["final_target"] = json!("node:");
        assert!(decode_profile(&data.to_string(), false).is_err());
        data["final_target"] = json!("proxy");
        data["version"] = json!(2);
        assert!(decode_profile(&data.to_string(), false).is_err());
        assert!(decode_profile(&" ".repeat(PROFILE_BYTES + 1), false).is_err());
    }
}
