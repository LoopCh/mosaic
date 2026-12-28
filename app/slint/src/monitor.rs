use crate::{Bridge, Dashboard, MonitorRow, MonitorState, Shell};
use mosaic_core::{
    controller::Snapshot,
    util::{fmt_utc, now_ms},
    Controller,
};
use serde_json::{json, Value};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::{collections::BTreeSet, io::Write, path::PathBuf};

fn model<T: Clone + 'static>(rows: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(rows))
}

fn tr(ru: bool, en: &'static str, russian: &'static str) -> &'static str {
    if ru {
        russian
    } else {
        en
    }
}

pub fn bind(ui: &Dashboard, bridge: &Bridge) {
    let m = ui.global::<MonitorState>();
    let weak = ui.as_weak();
    m.on_start(move || {
        let Some(ui) = weak.upgrade() else { return };
        let m = ui.global::<MonitorState>();
        if m.get_checking() || ui.global::<Shell>().get_busy() || m.get_session().is_empty() {
            return;
        }
        m.invoke_reset_check();
        let Some(hosts) = domains(&m.get_hosts()) else {
            m.set_progress(
                tr(
                    ui.global::<Shell>().get_ru(),
                    "Use 1–5 public domains or HTTPS links without credentials or custom ports.",
                    "Введите 1–5 публичных доменов или HTTPS-ссылок без паролей и портов.",
                )
                .into(),
            );
            return;
        };
        m.set_hosts(hosts.join(", ").into());
        m.set_run(m.get_run().wrapping_add(1));
        m.set_checking(true);
        m.invoke_next(0, 0);
    });
    let weak = ui.as_weak();
    let client = bridge.clone();
    m.on_next(move |index, passed| {
        if let Some(ui) = weak.upgrade() {
            check(&ui, &client, index, passed);
        }
    });
    let weak = ui.as_weak();
    let client = bridge.clone();
    m.on_cancel(move || {
        let Some(ui) = weak.upgrade() else { return };
        let m = ui.global::<MonitorState>();
        if m.get_checking() {
            m.set_checking(false);
            m.set_run(m.get_run().wrapping_add(1));
            m.set_progress(tr(ui.global::<Shell>().get_ru(), "Cancelled", "Отменено").into());
            client.cancel();
        }
    });

    let weak = ui.as_weak();
    m.on_filter(move || {
        if let Some(ui) = weak.upgrade() {
            filter_logs(&ui);
        }
    });
    let weak = ui.as_weak();
    m.on_log_text(move || {
        let Some(ui) = weak.upgrade() else {
            return SharedString::default();
        };
        let mut lines: Vec<_> = ui
            .global::<MonitorState>()
            .get_entries()
            .iter()
            // Clipboard summaries omit free-form messages and destinations.
            // The dedicated report includes detail redacted by mosaic-core.
            .map(|r| format!("{} {} [{}]", r.title, r.status, r.extra))
            .collect();
        lines.reverse();
        lines.join("\n").into()
    });
    let client = bridge.clone();
    let weak = ui.as_weak();
    m.on_toggle_verbose(move || {
        let Some(ui) = weak.upgrade() else { return };
        let m = ui.global::<MonitorState>();
        if let Ok(mut settings) = serde_json::from_str::<Value>(&m.get_settings_json()) {
            settings["verbose_log"] = json!(!m.get_verbose());
            client.send("set_settings", json!({"settings": settings}));
        }
    });
    let client = bridge.clone();
    let weak = ui.as_weak();
    m.on_export_report(move || {
        let Some(ui) = weak.upgrade() else { return };
        ui.global::<MonitorState>().set_export_message("".into());
        client.request("diagnostics", json!({}), |ui, report| {
            let Some(text) = report["text"].as_str() else {
                return;
            };
            let m = ui.global::<MonitorState>();
            let dir = PathBuf::from(m.get_data_dir().as_str()).join("logs");
            let text = text.to_owned();
            m.set_saving(true);
            let weak = ui.as_weak();
            std::thread::spawn(move || {
                let result = save_report(dir, &text);
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    let ru = ui.global::<Shell>().get_ru();
                    let m = ui.global::<MonitorState>();
                    m.set_saving(false);
                    m.set_export_message(
                        match result {
                            Ok(path) => {
                                format!("{}: {}", tr(ru, "Saved", "Сохранено"), path.display())
                            }
                            Err(e) => {
                                format!("{}: {e}", tr(ru, "Save failed", "Ошибка сохранения"))
                            }
                        }
                        .into(),
                    );
                });
            });
        });
    });
}

fn save_report(fallback: PathBuf, text: &str) -> std::io::Result<PathBuf> {
    let dir = mosaic_core::diag::downloads_dir(&fallback);
    std::fs::create_dir_all(&dir)?;
    let stamp = fmt_utc(now_ms()).replace([':', '-'], "");
    let path = dir.join(format!("mosaic-report-{stamp}.txt"));
    let mut options = std::fs::OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.write(true).create_new(true).open(&path)?;
    file.write_all(text.as_bytes())?;
    Ok(path)
}

pub fn refresh(ui: &Dashboard, snap: &Snapshot) {
    let m = ui.global::<MonitorState>();
    let ru = ui.global::<Shell>().get_ru();
    m.set_verbose(snap.settings.verbose_log);
    m.set_settings_json(
        serde_json::to_string(&snap.settings)
            .unwrap_or_default()
            .into(),
    );
    m.set_data_dir(snap.data_dir.as_str().into());
    let session = snap
        .status
        .since_ms
        .filter(|_| snap.status.connected)
        .map(|s| s.to_string())
        .unwrap_or_default();
    let reset = m.get_session().as_str() != session;
    if reset {
        m.set_run(m.get_run().wrapping_add(1));
        m.set_checking(false);
        m.set_session(session.into());
        m.invoke_reset_check();
    } else if m.get_checking() {
        return;
    }
    let ids: Vec<SharedString> = snap
        .nodes
        .iter()
        .map(|n| n.node.id.as_str().into())
        .collect();
    let names: Vec<SharedString> = snap
        .nodes
        .iter()
        .map(|n| {
            let mut name = crate::safe_name(&n.node.name).to_owned();
            if let Some(engine) = n.effective {
                name.push_str(&format!(" · {}", engine.label()));
            }
            if Some(&n.node.id) == snap.selected.as_ref() {
                name.insert_str(0, "✓ ");
            }
            name.into()
        })
        .collect();
    let none = SharedString::from(tr(ru, "No comparison", "Без сравнения"));
    if !reset
        && m.get_ids().iter().eq(ids.iter().cloned())
        && m.get_nodes().iter().eq(names.iter().cloned())
        && m.get_comparisons().row_data(0).as_ref() == Some(&none)
    {
        return;
    }
    let old = m.get_ids();
    let position = |index: i32| {
        let id = old.row_data(usize::try_from(index).ok()?)?;
        ids.iter().position(|v| *v == id)
    };
    let first = if reset { None } else { position(m.get_first()) }
        .or_else(|| {
            snap.nodes
                .iter()
                .position(|n| Some(&n.node.id) == snap.selected.as_ref())
        })
        .unwrap_or(0);
    let second = if reset {
        None
    } else {
        position(m.get_second() - 1)
    }
    .filter(|&i| i != first)
    .map_or(0, |i| i + 1);
    m.set_ids(model(ids));
    m.set_comparisons(model(
        std::iter::once(none).chain(names.iter().cloned()).collect(),
    ));
    m.set_nodes(model(names));
    m.set_first(first as i32);
    m.set_second(second as i32);
}

// Commas in a pasted URL can belong to a path or a token. Only submit hosts.
fn domains(input: &str) -> Option<Vec<String>> {
    let links = input.contains(['/', '?', '#']);
    let mut hosts = Vec::new();
    for part in input
        .split(|c: char| c.is_whitespace() || (!links && c == ','))
        .filter(|p| !p.is_empty())
    {
        if part.contains('\\') || part.starts_with('/') {
            return None;
        }
        let url = if part
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
        {
            url::Url::parse(part)
        } else {
            if part.contains("://") {
                return None;
            }
            url::Url::parse(&format!("https://{part}"))
        }
        .ok()?;
        if !url.username().is_empty() || url.password().is_some() || url.port().is_some() {
            return None;
        }
        let host = url.domain()?;
        let host = host.strip_suffix('.').unwrap_or(host);
        if !host.contains('.')
            || host.len() > 253
            || [
                ".local",
                ".localhost",
                ".internal",
                ".lan",
                ".home.arpa",
                ".onion",
            ]
            .iter()
            .any(|s| host.ends_with(s))
            || host.split('.').any(|p| {
                p.is_empty()
                    || p.len() > 63
                    || p.starts_with('-')
                    || p.ends_with('-')
                    || !p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return None;
        }
        if !hosts.iter().any(|h| h == host) {
            hosts.push(host.to_owned());
        }
        if hosts.len() > 5 {
            return None;
        }
    }
    (!hosts.is_empty()).then_some(hosts)
}

// Bridge drops the completion on dispatch failure. Release the form in that
// case too, without letting a late completion affect a new session.
struct Pending(Option<slint::Weak<Dashboard>>, i32);
impl Pending {
    fn complete(mut self) {
        self.0 = None;
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        let Some(weak) = self.0.take() else { return };
        let run = self.1;
        let _ = weak.upgrade_in_event_loop(move |ui| {
            let m = ui.global::<MonitorState>();
            if m.get_run() == run && m.get_checking() {
                m.set_checking(false);
                m.set_progress(
                    tr(
                        ui.global::<Shell>().get_ru(),
                        "Check interrupted",
                        "Проверка прервана",
                    )
                    .into(),
                );
            }
        });
    }
}

fn check(ui: &Dashboard, bridge: &Bridge, index: i32, passed: i32) {
    let m = ui.global::<MonitorState>();
    let hosts = m.get_hosts();
    let total = hosts.split(", ").count();
    let mut indices = vec![m.get_first()];
    if m.get_second() > 0 && m.get_second() != m.get_first() + 1 {
        indices.push(m.get_second() - 1);
    }
    let ids: Vec<String> = indices
        .iter()
        .filter_map(|&i| m.get_ids().row_data(i as usize).map(|s| s.to_string()))
        .collect();
    let names: Vec<String> = indices
        .iter()
        .filter_map(|&i| m.get_nodes().row_data(i as usize).map(|s| s.to_string()))
        .collect();
    let run = m.get_run();
    let pending = Pending(Some(ui.as_weak()), run);
    let Some(host) = hosts.split(", ").nth(index as usize) else {
        return;
    };
    let Ok(since) = m.get_session().parse::<u64>() else {
        return;
    };
    if ids.len() != indices.len() || names.len() != ids.len() {
        return;
    }
    m.set_progress(format!("{} / {total} · {host}…", index + 1).into());
    let args = json!({"request":{"host":host,"nodes":ids,"since_ms":since,"dns":m.get_dns()}});
    bridge.request("check_site", args, move |ui, report| {
        let m = ui.global::<MonitorState>();
        if m.get_run() != run {
            return;
        }
        let Some(results) = report["results"]
            .as_array()
            .filter(|v| v.len() == names.len())
        else {
            return;
        };
        let ru = ui.global::<Shell>().get_ru();
        let mut rows: Vec<_> = m.get_results().iter().collect();
        let mut redacted = m.get_redacted().to_string();
        let before = passed;
        let mut passed = passed;
        for (i, result) in results.iter().enumerate() {
            let row = site_row(ru, &report, &names[i], result);
            if row.tone == 1 {
                passed += 1;
            }
            rows.push(row);
            redacted.push_str(&format!(
                "#{}.{} DNS={} SOCKS(ms)={} TLS={} TLS(ms)={} HTTP={} total(ms)={} error={}\n",
                index + 1,
                i + 1,
                field(result, "dns"),
                field(result, "proxy_ms"),
                field(result, "tls"),
                field(result, "tls_ms"),
                field(result, "status"),
                field(result, "elapsed_ms"),
                field(result, "error")
            ));
        }
        if passed - before < names.len() as i32 {
            let advice = if passed > before {
                tr(
                    ru,
                    "Compare exit routes and filters on the two nodes.",
                    "Сравните маршруты и фильтры на двух узлах.",
                )
            } else if names.len() == 1 {
                tr(
                    ru,
                    "Try another node and a second website.",
                    "Сравните с другим узлом и проверьте второй сайт.",
                )
            } else {
                tr(
                    ru,
                    "Try a second website on both nodes.",
                    "Проверьте другой сайт через оба узла.",
                )
            };
            if let Some(last) = rows.last_mut() {
                last.extra = format!("{}\n{advice}", last.extra).into();
            }
        }
        m.set_results(model(rows));
        m.set_redacted(redacted.into());
        if index as usize + 1 == total {
            m.set_checking(false);
            m.set_progress(format!("HTTP 2xx: {passed} / {}", total * names.len()).into());
        } else {
            let weak = ui.as_weak();
            let _ = weak.upgrade_in_event_loop(move |ui| {
                let m = ui.global::<MonitorState>();
                if m.get_run() == run && m.get_checking() {
                    m.invoke_next(index + 1, passed);
                }
            });
        }
        // Successful requests have either completed or queued the next host.
        pending.complete();
    });
}

fn field(v: &Value, key: &str) -> String {
    match &v[key] {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => "-".into(),
    }
}

fn site_row(ru: bool, report: &Value, name: &str, r: &Value) -> MonitorRow {
    let (tone, status) = match r["status"].as_u64() {
        Some(code) => {
            let (tone, label) = match code {
                200..=299 => (1, tr(ru, "Accessible", "Доступен")),
                300..=399 => (2, tr(ru, "Redirect", "Переход")),
                400..=499 => (2, tr(ru, "Declined", "Отказ")),
                _ => (2, tr(ru, "Server response", "Ответ сервера")),
            };
            (tone, format!("{label} · HTTP {code}"))
        }
        None => (
            3,
            match r["error"].as_str().unwrap_or("") {
                "unavailable" => tr(ru, "Node unavailable", "Узел недоступен"),
                "proxy_failed" => tr(ru, "SOCKS failed", "Ошибка SOCKS"),
                "proxy_timeout" => tr(ru, "SOCKS timeout", "Тайм-аут SOCKS"),
                "tls_eof" => tr(ru, "TLS closed early", "Обрыв TLS"),
                "tls_reset" => tr(ru, "TLS reset", "Сброс TLS"),
                "tls_timeout" => tr(ru, "TLS timeout", "Тайм-аут TLS"),
                "tls_failed" => tr(ru, "TLS failed", "Ошибка TLS"),
                "certificate" => tr(ru, "Invalid certificate", "Ошибка сертификата"),
                "http_timeout" => tr(ru, "HTTP timeout", "Тайм-аут HTTP"),
                _ => tr(ru, "Invalid HTTP response", "Ошибка ответа HTTP"),
            }
            .to_owned(),
        ),
    };
    let ms = |key: &str| {
        r[key]
            .as_u64()
            .map(|n| format!("{n} {}", tr(ru, "ms", "мс")))
            .unwrap_or_else(|| "—".into())
    };
    let mut detail = format!(
        "SOCKS {}   ·   TLS {} / {}   ·   HTTPS {}",
        ms("proxy_ms"),
        field(r, "tls"),
        ms("tls_ms"),
        ms("elapsed_ms")
    );
    if let Some(dns) = r["dns"].as_str() {
        let answer = match dns {
            "ipv4" => "IPv4",
            "ipv6" => "IPv6",
            "nxdomain" => "NXDOMAIN",
            "empty" => tr(ru, "no address", "нет адреса"),
            "timeout" => tr(ru, "timeout", "тайм-аут"),
            _ => tr(ru, "failed", "ошибка"),
        };
        detail.push_str(&format!("   ·   DNS {answer}"));
        if !matches!(dns, "ipv4" | "ipv6") && tone != 3 {
            detail.push_str(tr(
                ru,
                "\nThe node may use another resolver.",
                "\nУзел может использовать другой DNS.",
            ));
        }
    }
    let route = &report["route"];
    let out = &route["outcome"];
    let mut extra = tr(
        ru,
        "Normal route (estimate): ",
        "Обычный маршрут (оценка): ",
    )
    .to_owned();
    if out.is_null() {
        extra.push_str(tr(ru, "IP lookup needed", "нужно определить IP"));
    } else {
        let rule = out["rule_index"]
            .as_u64()
            .map(|i| format!("{} {}", tr(ru, "rule", "правило"), i + 1))
            .unwrap_or_else(|| tr(ru, "default", "по умолчанию").to_owned());
        let target = match out["outbound"].as_str().unwrap_or("") {
            "node" => out["node"].as_str().unwrap_or("—"),
            "direct" => tr(ru, "direct", "напрямую"),
            "block" => tr(ru, "blocked", "блокировка"),
            "unavailable" => tr(ru, "unavailable", "недоступно"),
            other => other,
        };
        extra.push_str(&format!("{rule} → {target}"));
    }
    if route["needs_application"] == true {
        extra.push_str(tr(ru, " · Depends on app", " · Зависит от приложения"));
    }
    MonitorRow {
        title: format!("{} · {name}", field(report, "host")).into(),
        status: status.into(),
        detail: detail.into(),
        extra: extra.into(),
        tone,
    }
}

fn filter_logs(ui: &Dashboard) {
    let m = ui.global::<MonitorState>();
    let query = m.get_log_query().trim().to_lowercase();
    let source = m
        .get_sources()
        .row_data(m.get_source() as usize)
        .filter(|_| m.get_source() > 0);
    let level = match m.get_level() {
        1 => 2,
        2 => 3,
        _ => 0,
    };
    if query.is_empty() && source.is_none() && level == 0 {
        m.set_entries(m.get_history());
        return;
    }
    let entries = m
        .get_history()
        .iter()
        .filter(|r| {
            r.tone >= level
                && source.as_ref().is_none_or(|s| *s == r.extra)
                && (query.is_empty()
                    || r.detail.to_lowercase().contains(&query)
                    || r.extra.to_lowercase().contains(&query))
        })
        .collect();
    m.set_entries(model(entries));
}

fn logs(ui: &Dashboard, ctl: &Controller) {
    let m = ui.global::<MonitorState>();
    let all = SharedString::from(tr(
        ui.global::<Shell>().get_ru(),
        "All sources",
        "Все источники",
    ));
    let fresh = if m.get_paused() {
        Vec::new()
    } else {
        ctl.log_entries(m.get_sequence().parse().unwrap_or(0))
    };
    if fresh.is_empty() && m.get_sources().row_data(0).as_ref() == Some(&all) {
        return;
    }
    if let Some(last) = fresh.last() {
        m.set_sequence(last.seq.to_string().into());
    }
    let rows: Vec<_> = fresh
        .into_iter()
        .rev()
        .map(|e| MonitorRow {
            title: fmt_utc(e.ts).into(),
            status: e.level.to_ascii_uppercase().into(),
            tone: match e.level {
                "error" => 3,
                "warn" => 2,
                _ => 0,
            },
            detail: mosaic_core::diag::redact(&e.msg, &[]).into(),
            extra: e.source.into(),
        })
        .chain(m.get_history().iter())
        .take(5000)
        .collect();
    let sources: BTreeSet<_> = rows.iter().map(|r| r.extra.as_str()).collect();
    let sources: Vec<_> = std::iter::once(all)
        .chain(sources.into_iter().map(SharedString::from))
        .collect();
    if !m.get_sources().iter().eq(sources.iter().cloned()) {
        let selected = m
            .get_sources()
            .row_data(m.get_source() as usize)
            .filter(|_| m.get_source() > 0);
        let index = sources
            .iter()
            .position(|s| Some(s) == selected.as_ref())
            .unwrap_or(0);
        m.set_sources(model(sources));
        m.set_source(index as i32);
    }
    m.set_history(model(rows));
    filter_logs(ui);
}

pub(super) fn bytes(n: u64) -> String {
    let mut value = n as f64;
    for unit in ["B", "KiB", "MiB", "GiB", "TiB"] {
        if value < 1024. || unit == "TiB" {
            return format!("{value:.1} {unit}");
        }
        value /= 1024.;
    }
    unreachable!()
}

pub fn tick(ui: &Dashboard, ctl: &Controller) {
    let shell = ui.global::<Shell>();
    match shell.get_page().as_str() {
        "logs" => return logs(ui, ctl),
        "conns" => (),
        _ => return,
    }
    let m = ui.global::<MonitorState>();
    let ru = shell.get_ru();
    let now = now_ms();
    let mut rows = ctl.connections();
    m.set_active(rows.iter().filter(|r| r.ended_ms.is_none()).count() as i32);
    let query = m.get_query().trim().to_lowercase();
    let active = m.get_active_only();
    rows.retain(|r| {
        (!active || r.ended_ms.is_none())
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
    match m.get_sort() {
        1 => rows.sort_by_key(|r| std::cmp::Reverse(r.down)),
        2 => rows.sort_by_key(|r| std::cmp::Reverse(r.up)),
        3 => rows.sort_by(|a, b| a.host.cmp(&b.host)),
        _ => rows.sort_by_key(|r| std::cmp::Reverse((r.started_ms, r.id))),
    }
    let rows = rows
        .into_iter()
        .map(|r| {
            let (tone, status) = if r.error.is_some() {
                (3, tr(ru, "Error", "Ошибка"))
            } else if r.ended_ms.is_some() {
                (0, tr(ru, "Closed", "Закрыто"))
            } else {
                (1, tr(ru, "Active", "Активно"))
            };
            let secs = r.ended_ms.unwrap_or(now).saturating_sub(r.started_ms) / 1000;
            let mut detail = format!("{}   ·   {} → {}", r.network, r.rule, r.outbound);
            if let Some(engine) = r.engine {
                detail.push_str(&format!(" · {engine}"));
            }
            if let Some(process) = r.process {
                detail.push_str(&format!(" · {process}"));
            }
            let mut extra = format!(
                "↓ {}     ↑ {}     ·     {}:{:02}",
                bytes(r.down),
                bytes(r.up),
                secs / 60,
                secs % 60
            );
            if let Some(e) = r.error {
                extra.push_str(&format!(" · {e}"));
            }
            MonitorRow {
                title: format!("{}:{}", r.host, r.port).into(),
                status: status.into(),
                tone,
                detail: detail.into(),
                extra: extra.into(),
            }
        })
        .collect();
    m.set_connections(model(rows));
}

#[cfg(test)]
mod tests {
    use super::domains;

    #[test]
    fn paste_only_retains_unique_domains() {
        assert_eq!(
            domains("https://Example.org/path?a,b#secret example.org.").unwrap(),
            ["example.org"]
        );
        assert_eq!(domains("one.org,two.org").unwrap(), ["one.org", "two.org"]);
        for invalid in [
            "",
            "http://example.org",
            "https://user:pass@example.org",
            "example.org:8080",
            "127.1",
            "test.local",
            "a.org b.org c.org d.org e.org f.org",
        ] {
            assert!(domains(invalid).is_none(), "{invalid}");
        }
    }
}
