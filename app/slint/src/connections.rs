use crate::{
    config, monitor::bytes, ConfigRule, ConfigState, Dashboard, Shell, TrafficRow, TrafficState,
};
use mosaic_core::{
    model::{Rule, RuleKind},
    stats::ConnView,
    util::now_ms,
    Controller,
};
use slint::{ComponentHandle, Model, ModelRc, VecModel};
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap, HashSet},
    net::IpAddr,
    rc::Rc,
    sync::Arc,
};

// Same multi-label suffix exceptions as the Tauri connection matcher.
const MULTI: &str = "co.uk,org.uk,ac.uk,gov.uk,me.uk,ltd.uk,plc.uk,net.uk,co.jp,ne.jp,or.jp,ac.jp,go.jp,co.kr,or.kr,ne.kr,com.au,net.au,org.au,edu.au,gov.au,co.nz,net.nz,org.nz,com.br,net.br,org.br,gov.br,com.cn,net.cn,org.cn,gov.cn,com.hk,com.tw,org.tw,com.sg,com.my,co.id,co.in,net.in,org.in,co.za,com.mx,com.ar,com.tr,com.ua,org.ua,net.ua,com.ru,org.ru,msk.ru,spb.ru,com.pl,net.pl,org.pl,co.il,com.eg,com.sa,com.vn,co.th,in.th,com.ph,com.pk,com.ng,co.ke,github.io,gitlab.io,pages.dev,workers.dev,vercel.app,netlify.app,herokuapp.com,appspot.com,web.app,firebaseapp.com,blogspot.com,cloudfront.net,azurewebsites.net,amazonaws.com,r2.dev,fly.dev";
fn domain(host: &str) -> String {
    let host = host.trim_end_matches('.').to_lowercase();
    if host.parse::<IpAddr>().is_ok() {
        return host;
    }
    let mut parts = host.rsplitn(4, '.');
    let Some(tld) = parts.next() else { return host };
    let Some(second) = parts.next() else {
        return host;
    };
    let suffix = format!("{second}.{tld}");
    if let Some(third) = parts.next() {
        if MULTI.split(',').any(|s| s == suffix) {
            return format!("{third}.{suffix}");
        }
    }
    suffix
}
const MATCHES: [RuleKind; 5] = [
    RuleKind::DomainSuffix,
    RuleKind::Domain,
    RuleKind::ProcessName,
    RuleKind::IpCidr,
    RuleKind::Port,
];
fn candidate(r: &ConnView, k: RuleKind) -> Option<String> {
    let host = r.host.trim_end_matches('.');
    let ip = host.parse::<IpAddr>().ok();
    let value = match k {
        RuleKind::DomainSuffix if ip.is_none() => domain(host),
        RuleKind::Domain if ip.is_none() => host.to_lowercase(),
        RuleKind::IpCidr => {
            let addr = ip?;
            format!("{addr}/{}", if addr.is_ipv4() { 32 } else { 128 })
        }
        RuleKind::Port => r.port.to_string(),
        RuleKind::ProcessName => r.process.clone()?,
        _ => return None,
    };
    (!value.is_empty()
        && !value.contains(',')
        && !value.contains(char::is_control)
        && (k == RuleKind::ProcessName || !value.contains(char::is_whitespace)))
    .then_some(value)
}
fn unique(
    values: impl IntoIterator<Item = String>,
    existing: impl IntoIterator<Item = String>,
) -> Vec<String> {
    let mut seen: HashSet<_> = existing
        .into_iter()
        .map(|s| s.trim().to_lowercase())
        .collect();
    values
        .into_iter()
        .map(|v| v.trim().to_string())
        .filter(|s| !s.is_empty() && seen.insert(s.to_lowercase()))
        .collect()
}
fn fresh(cfg: &ConfigState<'_>, kind: i32, target: i32, values: Vec<String>) -> Vec<String> {
    let rules = cfg.get_rules();
    let have = rules
        .iter()
        .filter(|r| r.active && r.kind == kind && r.target == target)
        .flat_map(|r| r.value.split(',').map(String::from).collect::<Vec<_>>());
    unique(values, have)
}
#[derive(Default)]
struct Table {
    visible: Vec<(String, Vec<ConnView>)>,
    selected: BTreeMap<u64, ConnView>,
    expanded: HashSet<String>,
    grouping: i32,
    pending: Vec<ConnView>,
    target: String,
    session: String,
}
fn key(r: &ConnView, group: i32) -> String {
    match group {
        1 => r.process.clone().unwrap_or_else(|| "—".into()),
        2 => domain(&r.host),
        3 => r.rule.clone(),
        4 => r.outbound.clone(),
        _ => String::new(),
    }
}
fn model<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}
fn summary(items: &[ConnView], group: i32) -> String {
    let mut freq = HashMap::new();
    for r in items {
        let label = match group {
            1 => domain(&r.host),
            3 => r.outbound.clone(),
            _ => r.process.clone().unwrap_or_default(),
        };
        if !label.is_empty() {
            *freq.entry(label).or_insert(0usize) += 1;
        }
    }
    let mut list: Vec<_> = freq.into_iter().collect();
    list.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut line = list
        .iter()
        .take(3)
        .map(|p| p.0.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if list.len() > 3 {
        line.push_str(&format!(" +{}", list.len() - 3));
    }
    line
}
fn render(ui: &Dashboard, table: &mut Table, ctl: &Controller) {
    let m = ui.global::<TrafficState>();
    let ru = ui.global::<Shell>().get_ru();
    let session = ui.global::<crate::MonitorState>().get_session().to_string();
    if table.session != session {
        table.selected.clear();
        table.expanded.clear();
        table.session = session;
    }
    let mut rows = ctl.connections();
    let query = m.get_query().trim().to_lowercase();
    let now = now_ms();
    rows.retain(|r| {
        (!m.get_active_only() || r.ended_ms.is_none())
            && (query.is_empty()
                || [
                    &r.host,
                    &r.rule,
                    &r.outbound,
                    r.network,
                    r.process.as_deref().unwrap_or_default(),
                    r.engine.as_deref().unwrap_or_default(),
                    r.error.as_deref().unwrap_or_default(),
                ]
                .iter()
                .any(|s| s.to_lowercase().contains(&query))
                || r.port.to_string().contains(&query))
    });
    let sort = m.get_sort();
    rows.sort_by(|a, b| {
        let ord = match sort {
            1 => b.down.cmp(&a.down),
            2 => b.up.cmp(&a.up),
            3 => a.host.cmp(&b.host),
            4 => a.process.cmp(&b.process),
            5 => a.rule.cmp(&b.rule),
            6 => a.outbound.cmp(&b.outbound),
            7 => b
                .ended_ms
                .unwrap_or(now)
                .saturating_sub(b.started_ms)
                .cmp(&a.ended_ms.unwrap_or(now).saturating_sub(a.started_ms)),
            _ => b.started_ms.cmp(&a.started_ms),
        }
        .then(b.id.cmp(&a.id));
        if m.get_reverse() {
            ord.reverse()
        } else {
            ord
        }
    });
    let group = m.get_group();
    let mut groups: Vec<(String, Vec<ConnView>)> = vec![];
    let mut indexes = HashMap::new();
    m.set_all(!rows.is_empty() && rows.iter().all(|r| table.selected.contains_key(&r.id)));
    for r in rows {
        let name = key(&r, group);
        let i = *indexes.entry(name.clone()).or_insert_with(|| {
            groups.push((name, vec![]));
            groups.len() - 1
        });
        groups[i].1.push(r);
    }
    if table.grouping != group {
        table.expanded.clear();
        table.grouping = group;
    }
    if query.is_empty() && !m.get_active_only() {
        table.expanded.retain(|s| indexes.contains_key(s));
    }
    if group != 0 && matches!(sort, 1 | 2 | 7) {
        groups.sort_by_cached_key(|(_, rows)| {
            let total = match sort {
                7 => rows
                    .iter()
                    .map(|r| now.saturating_sub(r.started_ms))
                    .max()
                    .unwrap_or(0),
                _ => rows
                    .iter()
                    .map(|r| if sort == 1 { r.down } else { r.up })
                    .fold(0u64, u64::saturating_add),
            };
            if m.get_reverse() {
                total
            } else {
                u64::MAX - total
            }
        });
    }
    m.set_expanded(
        group != 0
            && !groups.is_empty()
            && groups.iter().all(|(name, _)| table.expanded.contains(name)),
    );
    let mut result = vec![];
    for (name, items) in &groups {
        if group != 0 {
            let folded = !table.expanded.contains(name);
            let errors = items.iter().filter(|r| r.error.is_some()).count();
            let active = items.iter().filter(|r| r.ended_ms.is_none()).count();
            let secs =
                now.saturating_sub(items.iter().map(|r| r.started_ms).min().unwrap_or(now)) / 1000;
            let mut stats = items.len().to_string();
            if active > 0 {
                stats.push_str(&if ru {
                    format!(" · активных: {active}")
                } else {
                    format!(" · active: {active}")
                });
            }
            if errors > 0 {
                stats.push_str(&if ru {
                    format!(" · ошибок: {errors}")
                } else {
                    format!(" · errors: {errors}")
                });
            }
            result.push(TrafficRow {
                key: format!("g{name}").into(),
                header: true,
                selected: items.iter().all(|r| table.selected.contains_key(&r.id)),
                title: format!("{}  {name}  ·  {}", if folded { "▸" } else { "▾" }, stats).into(),
                app: summary(items, group).into(),
                elapsed: format!("{}:{:02}", secs / 60, secs % 60).into(),
                partial: items.iter().any(|r| table.selected.contains_key(&r.id))
                    && items.iter().any(|r| !table.selected.contains_key(&r.id)),
                up: bytes(items.iter().map(|r| r.up).sum()).into(),
                down: bytes(items.iter().map(|r| r.down).sum()).into(),
                ..Default::default()
            });
            if folded {
                continue;
            }
        }
        for r in items {
            let host = match m.get_view() {
                1 => r.host.clone(),
                2 => domain(&r.host),
                _ if r.host.contains(':') => format!("[{}]:{}", r.host, r.port),
                _ => format!("{}:{}", r.host, r.port),
            };
            let secs = r.ended_ms.unwrap_or(now).saturating_sub(r.started_ms) / 1000;
            let outbound = match r.outbound.as_str() {
                "direct" if ru => "Напрямую",
                "block" if ru => "Блокировать",
                s => s,
            };
            result.push(TrafficRow {
                key: r.id.to_string().into(),
                title: host.into(),
                app: r.process.as_deref().unwrap_or("—").into(),
                rule: r.rule.as_str().into(),
                outbound: outbound.into(),
                up: bytes(r.up).into(),
                down: bytes(r.down).into(),
                elapsed: format!("{}:{:02}", secs / 60, secs % 60).into(),
                selected: table.selected.contains_key(&r.id),
                active: r.ended_ms.is_none(),
                error: r.error.as_deref().unwrap_or_default().into(),
                network: r.network.into(),
                engine: r.engine.as_deref().unwrap_or_default().into(),
                ..Default::default()
            });
        }
    }
    m.set_rows(model(result));
    m.set_count(table.selected.len() as i32);
    table.visible = groups;
}
fn fill(ui: &Dashboard, t: &mut Table) {
    let m = ui.global::<TrafficState>();
    let c = ui.global::<ConfigState>();
    let ru = ui.global::<Shell>().get_ru();
    let Some(&k) = MATCHES.get(m.get_kind() as usize) else {
        return;
    };
    let Some(target) = c.get_target_ids().row_data(m.get_target() as usize) else {
        return;
    };
    t.target = target.to_string();
    let vals = t
        .pending
        .iter()
        .filter_map(|r| candidate(r, k))
        .collect::<Vec<_>>();
    let skipped = t.pending.len() - vals.len();
    let vals = unique(vals, []);
    let n = vals.len();
    let vals = fresh(
        &c,
        config::KINDS.iter().position(|v| *v == k).unwrap() as i32,
        m.get_target(),
        vals,
    );
    let duplicates = n - vals.len();
    m.set_values(vals.join(", ").into());
    let hint = if k == RuleKind::DomainSuffix {
        if ru {
            "Включая поддомены. "
        } else {
            "Includes subdomains. "
        }
    } else {
        ""
    };
    m.set_note(
        if ru {
            format!("{hint}Уже добавлено: {duplicates} · Без значения: {skipped}")
        } else {
            format!("{hint}Already added: {duplicates} · Missing: {skipped}")
        }
        .into(),
    );
}
fn submit(ui: &Dashboard, t: &mut Table) {
    let m = ui.global::<TrafficState>();
    let sh = ui.global::<Shell>();
    let c = ui.global::<ConfigState>();
    let ru = sh.get_ru();
    let Some(&k) = MATCHES.get(m.get_kind() as usize) else {
        return;
    };
    let kind = config::KINDS.iter().position(|v| *v == k).unwrap() as i32;
    let Some(target) = c
        .get_target_ids()
        .iter()
        .position(|id| id.as_str() == t.target)
        .map(|i| i as i32)
    else {
        m.set_note(
            if ru {
                "Сервер удалён. Выберите другой маршрут."
            } else {
                "Server removed. Choose another route."
            }
            .into(),
        );
        return;
    };
    let vals = m
        .get_values()
        .split(|ch: char| {
            ch == ',' || ch == '\n' || (k != RuleKind::ProcessName && ch.is_whitespace())
        })
        .map(String::from)
        .collect();
    let value = fresh(&c, kind, target, vals).join(",");
    let rule = Rule {
        kind: k,
        value,
        target: t.target.clone(),
        enabled: true,
    };
    if !config::valid_rule(&rule)
        || rule.value.len() > 65536
        || (matches!(k, RuleKind::Domain | RuleKind::DomainSuffix)
            && rule
                .value
                .split(',')
                .any(|v| v.contains(['/', ':', '?', '#', '@']) || v.parse::<IpAddr>().is_ok()))
    {
        m.set_note(
            if ru {
                "Нет новых значений или неверный формат."
            } else {
                "No new values or invalid format."
            }
            .into(),
        );
        return;
    }
    let mut rows: Vec<_> = c.get_rules().iter().collect();
    let at = if m.get_top() { 0 } else { rows.len() };
    rows.insert(
        at,
        ConfigRule {
            kind,
            target,
            active: true,
            value: rule.value.into(),
        },
    );
    c.set_rules(model(rows));
    c.set_show_profile(false);
    c.invoke_rules_edited();
    c.set_jump(at as i32);
    for r in t.pending.drain(..) {
        t.selected.remove(&r.id);
    }
    m.set_open(false);
    m.set_values(Default::default());
    sh.set_page("rules".into());
    sh.set_error(false);
    sh.set_message(
        if ru {
            "Правило в черновике. Нажмите «Сохранить», чтобы применить."
        } else {
            "Rule added to draft. Save rules to apply."
        }
        .into(),
    );
}
pub fn bind(ui: &Dashboard, ctl: &Arc<Controller>) {
    let table = Rc::new(RefCell::new(Table::default()));
    let m = ui.global::<TrafficState>();
    let weak = ui.as_weak();
    let controller = ctl.clone();
    let data = table.clone();
    m.on_refresh(move || {
        let Some(ui) = weak.upgrade() else { return };
        let m = ui.global::<TrafficState>();
        if !m.get_open() && ui.global::<Shell>().get_page() == "conns" {
            if let Ok(mut table) = data.try_borrow_mut() {
                render(&ui, &mut table, &controller);
            }
        }
    });
    let weak = ui.as_weak();
    let controller = ctl.clone();
    m.on_action(move |action, id| {
        let Some(ui) = weak.upgrade() else { return };
        let m = ui.global::<TrafficState>();
        let mut t = table.borrow_mut();
        match action.as_str() {
            "fill" => {
                fill(&ui, &mut t);
                return;
            }
            "submit" => {
                submit(&ui, &mut t);
                return;
            }
            "cancel" => {
                t.pending.clear();
                m.set_open(false);
                m.set_values(Default::default());
            }
            "fold-all" => {
                t.expanded = if !m.get_expanded() {
                    t.visible.iter().map(|(name, _)| name.clone()).collect()
                } else {
                    HashSet::new()
                };
            }
            "fold" => {
                if let Some(name) = id.strip_prefix('g') {
                    if !t.expanded.remove(name) {
                        t.expanded.insert(name.into());
                    }
                }
            }
            "clear" => t.selected.clear(),
            _ => {
                let items: Vec<_> = if action == "selected" {
                    t.selected.values().cloned().collect()
                } else {
                    let numeric = id.parse::<u64>().ok();
                    t.visible
                        .iter()
                        .filter(|(name, _)| id.strip_prefix('g').is_none_or(|v| v == name))
                        .flat_map(|(_, items)| items)
                        .filter(|r| id.is_empty() || id.starts_with('g') || Some(r.id) == numeric)
                        .cloned()
                        .collect()
                };
                let Some(first) = items.first() else { return };
                match action.as_str() {
                    "preview" => {
                        let c = ui.global::<ConfigState>();
                        c.set_show_profile(false);
                        c.set_host(first.host.as_str().into());
                        c.set_port(first.port.to_string().into());
                        c.set_application(first.process.as_deref().unwrap_or_default().into());
                        ui.global::<Shell>().set_page("rules".into());
                        m.set_preview_id(first.id.to_string().into());
                        c.invoke_preview();
                        m.set_preview_id(Default::default());
                        return;
                    }
                    "toggle" => {
                        let clear = items.iter().all(|r| t.selected.contains_key(&r.id));
                        for r in items {
                            if clear {
                                t.selected.remove(&r.id);
                            } else {
                                t.selected.insert(r.id, r);
                            }
                        }
                    }
                    "add" | "selected" => {
                        let counts: Vec<_> = MATCHES
                            .iter()
                            .map(|k| {
                                items
                                    .iter()
                                    .filter_map(|r| candidate(r, *k))
                                    .collect::<HashSet<_>>()
                                    .len() as i32
                            })
                            .collect();
                        let kind = if id.starts_with('g') && m.get_group() == 1 && counts[2] > 0 {
                            2
                        } else {
                            counts.iter().position(|n| *n > 0).unwrap_or(4)
                        };
                        m.set_counts(model(counts));
                        m.set_kind(kind as i32);
                        m.set_target(
                            if items
                                .iter()
                                .any(|r| matches!(r.outbound.as_str(), "direct" | "block"))
                            {
                                0
                            } else {
                                1
                            },
                        );
                        m.set_top(true);
                        m.set_size(items.len() as i32);
                        t.pending = items;
                        fill(&ui, &mut t);
                        m.set_open(true);
                        return;
                    }
                    _ => return,
                }
            }
        }
        render(&ui, &mut t, &controller);
    });
}
#[cfg(test)]
mod tests {
    use super::*;
    fn row(host: &str) -> ConnView {
        ConnView {
            id: 7,
            host: host.into(),
            port: 443,
            process: Some("Test Browser.exe".into()),
            network: "tcp",
            rule: "final".into(),
            outbound: "proxy".into(),
            engine: None,
            started_ms: 1,
            ended_ms: Some(2),
            up: 0,
            down: 0,
            error: None,
        }
    }
    #[test]
    fn summary_prefers_common_domains() {
        let rows = [
            "a.example.org",
            "test.net",
            "b.example.org",
            "z.com",
            "a.dev",
        ]
        .map(row);
        assert_eq!(summary(&rows, 1), "example.org, a.dev, test.net +1");
    }
    #[test]
    fn domain_matchers() {
        let r = row("Api.Example.Co.Uk.");
        assert_eq!(candidate(&r, MATCHES[0]).unwrap(), "example.co.uk");
        assert_eq!(candidate(&r, MATCHES[1]).unwrap(), "api.example.co.uk");
        assert_eq!(domain("www.user.github.io"), "user.github.io");
        assert_eq!(candidate(&r, MATCHES[2]).unwrap(), "Test Browser.exe");
        assert_eq!(candidate(&r, MATCHES[4]).unwrap(), "443");
        assert_eq!(candidate(&r, MATCHES[3]), None);
    }
    #[test]
    fn ips_are_not_domains() {
        for (h, cidr) in [
            ("2001:db8::1", "2001:db8::1/128"),
            ("192.0.2.1", "192.0.2.1/32"),
        ] {
            let r = row(h);
            assert_eq!(candidate(&r, MATCHES[0]), None);
            assert_eq!(candidate(&r, MATCHES[3]).unwrap(), cidr);
        }
    }
    #[test]
    fn no_duplicates_or_extra_values() {
        assert_eq!(
            unique(["A".into(), " B".into(), "b".into()], ["a".into()]),
            ["B"]
        );
        assert!(candidate(&row("host,other.com"), RuleKind::Domain).is_none());
    }
}
