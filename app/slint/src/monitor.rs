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
            m.set_progress(
                tr(
                    ui.global::<Shell>().get_ru(),
                    "Check cancelled.",
                    "Проверка отменена.",
                )
                .into(),
            );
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
        let lines: Vec<_> = ui
            .global::<MonitorState>()
            .get_entries()
            .iter()
            // Clipboard summaries omit free-form messages and destinations.
            // The dedicated report includes detail redacted by mosaic-core.
            .map(|r| format!("{} {} [{}]", r.title, r.status, share_source(&r.extra)))
            .collect();
        lines.join("\n").into()
    });
    let client = bridge.clone();
    let weak = ui.as_weak();
    m.on_toggle_verbose(move || {
        let Some(ui) = weak.upgrade() else { return };
        let m = ui.global::<MonitorState>();
        if let Ok(mut settings) = serde_json::from_str::<Value>(&m.get_settings_json()) {
            settings["verbose_log"] = json!(!m.get_verbose());
            client.request("set_settings", json!({"settings": settings}), |ui, _| {
                let sh = ui.global::<Shell>();
                sh.set_message(
                    if ui.global::<MonitorState>().get_verbose() {
                        tr(
                            sh.get_ru(),
                            "Verbose log on: every connection is logged",
                            "Подробный журнал включён: записывается каждое соединение",
                        )
                    } else {
                        tr(sh.get_ru(), "Verbose log off", "Подробный журнал выключен")
                    }
                    .into(),
                );
            });
        }
    });
    let client = bridge.clone();
    let weak = ui.as_weak();
    m.on_export_report(move |open_logs| {
        let Some(ui) = weak.upgrade() else { return };
        let m = ui.global::<MonitorState>();
        if m.get_saving() || ui.global::<Shell>().get_busy() {
            return;
        }
        m.set_export_message("".into());
        let dir = client.ctl.logs_dir();
        if open_logs {
            let weak = ui.as_weak();
            std::thread::spawn(move || {
                if !dir.is_absolute()
                    || !dir.symlink_metadata().is_ok_and(|m| m.is_dir())
                    || mosaic_core::diag::open_folder(&dir).is_err()
                {
                    let _ = weak.upgrade_in_event_loop(|ui| {
                        let sh = ui.global::<Shell>();
                        sh.set_error(true);
                        sh.set_message(
                            tr(
                                sh.get_ru(),
                                "Cannot open the logs folder",
                                "Не удалось открыть папку логов",
                            )
                            .into(),
                        );
                    });
                }
            });
            return;
        }
        client.request("diagnostics", json!({}), move |ui, report| {
            let Some(text) = report["text"].as_str() else {
                return;
            };
            let m = ui.global::<MonitorState>();
            let text = text.to_owned();
            m.set_saving(true);
            let weak = ui.as_weak();
            std::thread::spawn(move || {
                let result = save_report(dir.clone(), &text);
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    let ru = ui.global::<Shell>().get_ru();
                    let m = ui.global::<MonitorState>();
                    m.set_saving(false);
                    m.set_export_message(
                        match result {
                            Ok(path) => {
                                let location = if path.parent() == Some(dir.as_path()) {
                                    tr(ru, "Logs folder", "Папка логов")
                                } else {
                                    tr(ru, "Downloads", "Загрузки")
                                };
                                format!(
                                    "{}: {location} / {}",
                                    tr(ru, "Report saved", "Отчёт сохранён"),
                                    path.file_name().unwrap_or_default().to_string_lossy()
                                )
                            }
                            Err(_) => tr(ru, "Could not save report", "Не удалось сохранить отчёт")
                                .to_owned(),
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
                name.push_str(tr(ru, " · Selected", " · Выбран"));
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
    if input.chars().count() > 2048 {
        return None;
    }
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
    let ru = ui.global::<Shell>().get_ru();
    m.set_progress(
        format!(
            "{} {} {total} · {} {host}…",
            index + 1,
            tr(ru, "of", "из"),
            tr(ru, "Checking", "Проверяем")
        )
        .into(),
    );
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
        let mut passed = passed;
        for (i, result) in results.iter().enumerate() {
            let row = site_row(ru, &report, &names[i], result);
            if row.tone == 1 {
                passed += 1;
            }
            rows.push(row);
            redacted.push_str(&summary(index + 1, i + 1, result));
        }
        m.set_results(model(rows));
        m.set_redacted(redacted.into());
        if index as usize + 1 == total {
            m.set_checking(false);
            m.set_progress(
                format!(
                    "{}: {passed} {} {}",
                    tr(ru, "HTTP 2xx responses", "Ответов HTTP 2xx"),
                    tr(ru, "of", "из"),
                    total * names.len()
                )
                .into(),
            );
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

// Keep the clipboard format closed to unexpected strings from future core versions.
fn summary(host: i32, node: usize, r: &Value) -> String {
    let number = |key: &str| {
        r[key]
            .as_u64()
            .map_or_else(|| "-".to_owned(), |v| v.to_string())
    };
    let known = |key: &str, values: &[&str]| {
        r[key]
            .as_str()
            .filter(|v| values.contains(v))
            .unwrap_or("-")
            .to_owned()
    };
    format!(
        "#{host}.{node} DNS={} SOCKS(ms)={} TLS={} TLS(ms)={} HTTP={} total(ms)={} error={}\n",
        known(
            "dns",
            &["ipv4", "ipv6", "nxdomain", "empty", "timeout", "failed"]
        ),
        number("proxy_ms"),
        known("tls", &["1.2", "1.3"]),
        number("tls_ms"),
        number("status"),
        number("elapsed_ms"),
        known(
            "error",
            &[
                "unavailable",
                "proxy_failed",
                "proxy_timeout",
                "tls_eof",
                "tls_reset",
                "tls_timeout",
                "tls_failed",
                "certificate",
                "http_timeout",
                "http_failed"
            ]
        )
    )
}

fn site_row(ru: bool, report: &Value, name: &str, r: &Value) -> MonitorRow {
    let (tone, status) = if let Some(error) = r["error"].as_str() {
        (3, match error {
            "unavailable" => tr(ru, "Node unavailable in this session. Check its profile and engine.", "Узел недоступен в этом сеансе. Проверьте профиль и движок."),
            "proxy_failed" => tr(ru, "SOCKS connection failed. Check the engine and node.", "Не удалось подключиться через SOCKS. Проверьте движок и узел."),
            "proxy_timeout" => tr(ru, "SOCKS connection timed out.", "Истекло время подключения через SOCKS."),
            "tls_eof" => tr(ru, "The connection closed before TLS completed (EOF). Check the exit route and site.", "Соединение закрылось до завершения TLS (EOF). Проверьте маршрут на сервере и доступность сайта."),
            "tls_reset" => tr(ru, "Connection reset during TLS.", "Соединение сброшено во время TLS."),
            "tls_timeout" => tr(ru, "TLS handshake timed out.", "Истекло время ожидания TLS."),
            "tls_failed" => tr(ru, "TLS negotiation failed.", "Не удалось согласовать TLS."),
            "certificate" => tr(ru, "Certificate verification failed. Check the device clock and domain.", "Сертификат не прошёл проверку. Проверьте часы устройства и домен."),
            "http_timeout" => tr(ru, "TLS succeeded, but the HTTP response timed out.", "TLS установлен, но время ожидания HTTP истекло."),
            _ => tr(ru, "TLS succeeded, but no valid HTTP status arrived.", "TLS установлен, но корректный HTTP-ответ не получен."),
        }.to_owned())
    } else {
        match r["status"].as_u64() {
            Some(code @ 200..=299) => (
                1,
                format!("{} · HTTP {code}", tr(ru, "Accessible", "Доступен")),
            ),
            Some(code @ 300..=399) => (
                2,
                format!(
                    "HTTP {code} · {}",
                    tr(ru, "Redirect not followed", "Перенаправление без перехода")
                ),
            ),
            Some(code @ 400..=499) => (
                2,
                format!(
                    "{} · HTTP {code}",
                    tr(ru, "Request declined", "Запрос отклонён")
                ),
            ),
            Some(code) => (
                2,
                format!("{} · HTTP {code}", tr(ru, "Server error", "Ошибка сервера")),
            ),
            None => (
                3,
                tr(ru, "Invalid HTTP response", "Ошибка ответа HTTP").to_owned(),
            ),
        }
    };
    let ms = |key: &str| {
        r[key]
            .as_u64()
            .map(|n| format!("{n} {}", tr(ru, "ms", "мс")))
            .unwrap_or_else(|| "—".into())
    };
    let dns = match r["dns"].as_str() {
        None => "",
        Some("ipv4") => tr(ru, "IPv4 answer", "Получен IPv4"),
        Some("ipv6") => tr(ru, "IPv6 answer", "Получен IPv6"),
        Some("nxdomain") => tr(ru, "Domain not found", "Домен не найден"),
        Some("empty") => tr(ru, "No addresses", "Нет адресов"),
        Some("timeout") => tr(ru, "Timeout", "Нет ответа вовремя"),
        _ => tr(ru, "Query failed", "Ошибка запроса"),
    };
    let tls = r["tls"]
        .as_str()
        .map(|version| format!("TLS {version} · {}", ms("tls_ms")))
        .unwrap_or_else(|| "—".into());
    let route = &report["route"];
    let out = &route["outcome"];
    let mut extra = tr(
        ru,
        "Normal route (estimate): ",
        "Обычный маршрут (прогноз): ",
    )
    .to_owned();
    if out.is_null() {
        extra.push_str(tr(ru, "IP lookup needed", "нужно определить IP"));
    } else {
        let rule = out["rule_index"]
            .as_u64()
            .map(|i| format!("{} {}", tr(ru, "Rule", "Правило"), i + 1))
            .unwrap_or_else(|| tr(ru, "default", "по умолчанию").to_owned());
        let target = match out["outbound"].as_str().unwrap_or("") {
            "node" => crate::safe_name(out["node"].as_str().unwrap_or("—")),
            "direct" => tr(ru, "direct", "напрямую"),
            "block" => tr(ru, "blocked", "блокировка"),
            "unavailable" => tr(ru, "unavailable", "недоступно"),
            other => other,
        };
        extra.push_str(&format!("{rule} → {target}"));
    }
    if route["needs_application"] == true {
        extra.push_str(tr(
            ru,
            ". An app rule may change this.",
            ". Правило для приложения может изменить маршрут.",
        ));
    }
    MonitorRow {
        title: report["host"].as_str().unwrap_or("—").into(),
        node: name.into(),
        status: status.into(),
        detail: dns.into(),
        down: ms("proxy_ms").into(),
        up: tls.into(),
        elapsed: if r["error"] == "unavailable" {
            "—".into()
        } else {
            ms("elapsed_ms").into()
        },
        extra: extra.into(),
        tone,
    }
}

// A bracketed prefix can be supplied by an engine, so it is not inherently safe to share.
fn share_source(source: &str) -> &str {
    match source {
        "app" | "settings" | "hub" | "tun" | "Xray" | "sing-box" | "smart" | "subs" | "dns"
        | "adapter" | "engine" | "update" => source,
        _ => "other",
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
                    || format!("{} {}", r.extra, r.detail)
                        .to_lowercase()
                        .contains(&query))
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
    let history = m.get_history();
    let skip = (history.row_count() + fresh.len()).saturating_sub(5000);
    let mut rows: Vec<_> = history
        .iter()
        .chain(fresh.into_iter().map(|e| {
            let stamp = fmt_utc(e.ts);
            MonitorRow {
                title: stamp.as_str().into(),
                elapsed: stamp[11..23].into(),
                status: e.level.to_ascii_uppercase().into(),
                tone: match e.level {
                    "error" => 3,
                    "warn" => 2,
                    _ => 0,
                },
                detail: mosaic_core::diag::redact(&e.msg, &[]).into(),
                extra: mosaic_core::diag::redact(&e.source, &[]).into(),
                ..Default::default()
            }
        }))
        .skip(skip)
        .collect();
    let sources: BTreeSet<_> = rows.iter().map(|r| r.extra.as_str()).collect();
    let sources: Vec<_> = std::iter::once(all)
        .chain(sources.into_iter().map(SharedString::from))
        .collect();
    // Reuse the optional row columns: source selector index, and totals on
    // the newest unfiltered row. Keep the public model shared with Slint.
    let mut warnings = 0;
    let mut errors = 0;
    for row in &mut rows {
        warnings += usize::from(row.tone >= 2);
        errors += usize::from(row.tone == 3);
        row.node = (1 + sources[1..]
            .binary_search_by(|s| s.as_str().cmp(row.extra.as_str()))
            .unwrap_or_default())
        .to_string()
        .into();
    }
    if let Some(last) = rows.last_mut() {
        last.down = warnings.to_string().into();
        last.up = errors.to_string().into();
    }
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
    ui.global::<crate::TrafficState>().invoke_refresh();
}

#[cfg(test)]
mod tests {
    use super::{domains, share_source, summary};

    #[test]
    fn clipboard_excludes_unexpected_fields_and_values() {
        let r = serde_json::json!({"host":"private", "node":"private", "error":"private", "dns":"private", "tls":"private", "status":200, "elapsed_ms":"private"});
        assert_eq!(
            summary(1, 2, &r),
            "#1.2 DNS=- SOCKS(ms)=- TLS=- TLS(ms)=- HTTP=200 total(ms)=- error=-\n"
        );
        assert_eq!(share_source("private"), "other");
        assert_eq!(share_source("hub"), "hub");
    }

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
