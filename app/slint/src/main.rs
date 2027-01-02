//! Native desktop client. Slint owns all display models on the main thread.
//! Mutations run on Tokio, then deliver a new snapshot through a weak handle.
//! The one-second status path does not serialize the profile database.
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use mosaic_core::{controller::Snapshot, model::Mode, Controller};
use serde_json::{json, Value};
use slint::{ComponentHandle, Timer, TimerMode};
use std::{
    sync::{atomic::Ordering::Relaxed, Arc},
    time::Duration,
};

mod config;
mod connections;
mod monitor;
mod nodes;
#[path = "../../src-tauri/src/single.rs"]
mod single;
mod tray;

slint::slint! {
    #[edition = "1.19"]
    export { Dashboard, Shell, RouteRow, TrafficState, TrafficRow, NodesState, MonitorState, ConfigState, ServerRow, SubscriptionRow, MonitorRow, ConfigRule, ConfigOption } from "ui.slint";
}

fn text(ru: bool, r: &'static str, e: &'static str) -> &'static str {
    if ru {
        r
    } else {
        e
    }
}
fn russian(setting: &str) -> bool {
    match setting {
        "en" => false,
        "ru" => true,
        _ => mosaic_core::sys::ui_lang_is_ru(),
    }
}
use monitor::bytes;

struct Traffic {
    previous: Option<(std::time::Instant, u64, u64)>,
    samples: [[u64; 120]; 2],
}

impl Traffic {
    fn sample(&mut self, sh: &Shell<'_>, ctl: &Controller) {
        let now = std::time::Instant::now();
        let up = ctl.stats.up.load(Relaxed);
        let down = ctl.stats.down.load(Relaxed);
        let Some((before, sent, received)) = self.previous.replace((now, up, down)) else {
            return;
        };
        let elapsed = now.duration_since(before).as_secs_f64().max(0.1);
        let rate = |n: u64| (n as f64 / elapsed) as u64;
        let a = rate(up.saturating_sub(sent));
        let b = rate(down.saturating_sub(received));
        sh.set_upload_rate(format!("{}/s", bytes(a)).into());
        sh.set_download_rate(format!("{}/s", bytes(b)).into());
        if a == 0 && b == 0 && self.samples.iter().flatten().all(|n| *n == 0) {
            return;
        }
        for (data, rate) in self.samples.iter_mut().zip([a, b]) {
            data.rotate_left(1);
            data[119] = rate;
        }
        let peak = self
            .samples
            .iter()
            .flatten()
            .copied()
            .max()
            .unwrap_or_default()
            .max(1024);
        sh.set_peak(format!("{}/s", bytes(peak)).into());
        sh.set_sent(chart(&self.samples[0], peak as f32, [244, 114, 182]));
        sh.set_traffic(chart(&self.samples[1], peak as f32, [56, 189, 248]));
    }
}

// Both directions share one scale and the same two-minute time axis.
fn chart(samples: &[u64; 120], peak: f32, rgb: [u8; 3]) -> slint::Image {
    let mut buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(596, 96);
    let pixels = buffer.make_mut_bytes();
    let mut previous = 0.;
    for x in 0..596 {
        let i = x / 5;
        let t = (x % 5) as f32 / 5.;
        let y = 93.
            - 90. * (samples[i] as f32 * (1. - t) + samples[(i + 1).min(119)] as f32 * t) / peak;
        if x == 0 {
            previous = y;
        }
        for row in (y.min(previous) as usize).saturating_sub(1)..96 {
            let pixel = &mut pixels[(row * 596 + x) * 4..][..4];
            pixel[..3].copy_from_slice(&rgb);
            pixel[3] = if row as f32 <= y.max(previous) + 1. {
                240
            } else {
                75 - (row * 3 / 4) as u8
            };
        }
        previous = y;
    }
    slint::Image::from_rgba8(buffer)
}
fn safe_name(name: &str) -> &str {
    if name.contains(['/', '\\', '?', '#', '@', '=']) || name.contains(char::is_control) {
        "•••"
    } else {
        name
    }
}
fn refresh(ui: &Dashboard, s: &Snapshot) {
    let sh = ui.global::<Shell>();
    let ru = russian(&s.settings.ui_language);
    sh.set_ru(ru);
    sh.set_revision(
        format!(
            "{}:{:?}:{}",
            s.revision, s.status.since_ms, s.status.kill_switch
        )
        .into(),
    );
    sh.set_connected(s.status.connected);
    sh.set_blocked(s.status.kill_switch == "blocking");
    sh.set_mode(
        match s.status.mode.unwrap_or(s.settings.mode) {
            Mode::Tun => "tun",
            Mode::Proxy => "proxy",
            Mode::SystemProxy => "system_proxy",
        }
        .into(),
    );
    if let Some(n) = s
        .nodes
        .iter()
        .find(|n| Some(&n.node.id) == s.selected.as_ref())
    {
        let name = safe_name(&n.node.name);
        sh.set_avatar(nodes::avatar(name).into());
        sh.set_node(
            if name.trim().is_empty() {
                n.node.protocol.name()
            } else {
                name
            }
            .into(),
        );
        sh.set_engine(n.effective.map(|k| k.label()).unwrap_or("—").into());
        sh.set_protocol(n.summary.as_str().into());
    } else {
        sh.set_node(Default::default());
        sh.set_avatar(Default::default());
        sh.set_protocol(Default::default());
        sh.set_engine(Default::default());
    }
    sh.set_port(s.status.listen_port.unwrap_or(s.settings.listen_port) as i32);
    let lan = if s.status.connected {
        s.status.lan
    } else {
        s.settings.allow_lan
    };
    let address = if lan {
        s.lan_ip.as_deref().unwrap_or("LAN")
    } else {
        "127.0.0.1"
    };
    sh.set_listen(format!("{address}:{}", sh.get_port()).into());
    sh.set_dns_protected(s.status.dns_protected);
    sh.set_updatable(s.engine_updates);
    sh.set_updated(s.engines_updated);
    for engine in &s.engines {
        let state = if engine.running {
            text(ru, "работает", "running")
        } else if engine.path.is_some() {
            text(ru, "установлен", "installed")
        } else {
            text(ru, "не найден", "missing")
        };
        let line = format!(
            "{}   ·   {}   ·   {} {}",
            engine.name,
            state,
            engine.nodes,
            text(ru, "узл.", "nodes")
        );
        if engine.kind.slug() == "xray" {
            sh.set_xray(line.into())
        } else {
            sh.set_singbox(line.into())
        }
    }
    if s.status.routes.iter().any(|r| !r.main) {
        let routes = s
            .status
            .routes
            .iter()
            .map(|r| {
                let mut labels: Vec<_> = r.rules.iter().take(3).map(|v| v.as_str()).collect();
                if r.everything_else {
                    labels.push(text(ru, "Остальное", "Everything else"));
                }
                let status = match (s.status.connected, r.state) {
                    (false, _) => "—".to_owned(),
                    (_, "down") => text(ru, "Недоступен", "Down").to_owned(),
                    (_, "ok") => {
                        r.ms.map_or_else(|| "OK".to_owned(), |ms| format!("{ms} ms"))
                    }
                    _ => text(ru, "Проверить", "Test").to_owned(),
                };
                RouteRow {
                    id: r.id.as_str().into(),
                    name: safe_name(&r.name).into(),
                    rules: labels.join(", ").into(),
                    status: status.into(),
                    down: r.state == "down",
                }
            })
            .collect::<Vec<_>>();
        sh.set_routes(slint::ModelRc::new(slint::VecModel::from(routes)));
    } else {
        sh.set_routes(Default::default());
    }
    nodes::refresh(ui, s);
    config::refresh(ui, s);
    monitor::refresh(ui, s);
}

fn telemetry(ui: &Dashboard, ctl: &Controller) -> bool {
    let sh = ui.global::<Shell>();
    let ru = sh.get_ru();
    if sh.get_busy() {
        if let Some(step) = ctl.progress().step {
            sh.set_lit(match step {
                "engines" => 6,
                "check" => 10,
                "route" => 13,
                "dns" => 15,
                _ => 2,
            });
            sh.set_progress(
                match step {
                    "dns" => text(ru, "Разрешение адресов…", "Resolving hosts…"),
                    "engines" => text(ru, "Запуск движков…", "Starting engines…"),
                    "check" => text(ru, "Проверка соединения…", "Checking connection…"),
                    "route" => text(ru, "Настройка маршрутов…", "Configuring routes…"),
                    _ => text(ru, "Подготовка…", "Preparing…"),
                }
                .into(),
            );
        }
    }
    let Some(mosaic_core::controller::DesktopStatus {
        revision,
        since,
        kill,
        degraded,
        latency,
        partial,
    }) = ctl.desktop_status()
    else {
        return false;
    };
    let online = since.is_some();
    sh.set_connected(online);
    sh.set_degraded(online && (degraded || partial));
    sh.set_partial(online && !degraded && partial);
    sh.set_blocked(kill == "blocking");
    sh.set_status(
        match (online, degraded, kill) {
            (false, _, "blocking") => text(ru, "Трафик заблокирован", "Traffic blocked"),
            (false, _, _) => text(ru, "Отключено", "Disconnected"),
            (true, true, _) => text(ru, "Узел не отвечает", "Node not responding"),
            (true, false, _) if partial => {
                text(ru, "Часть маршрутов недоступна", "Some routes unavailable")
            }
            (true, false, _) => text(ru, "Подключено", "Connected"),
        }
        .into(),
    );
    sh.set_kill(kill.into());
    if cfg!(windows) {
        sh.set_mode_hint(match sh.get_mode().as_str() {
            "tun" => text(ru, "TUN направляет системный трафик через Mosaic. Нужны права администратора и Wintun.", "TUN routes system traffic through Mosaic. Requires administrator rights and Wintun."),
            "system_proxy" => text(ru, "Mosaic изменяет настройки прокси Windows для поддерживающих их приложений.", "Mosaic changes Windows proxy settings for apps that use them."),
            _ => "",
        }.into());
    }

    sh.set_ping(
        latency
            .filter(|_| online)
            .map(|ms| format!("{ms} ms"))
            .unwrap_or_else(|| "—".into())
            .into(),
    );
    let elapsed = since.map_or(0, |start| {
        mosaic_core::util::now_ms().saturating_sub(start) / 1000
    });
    sh.set_uptime(
        if elapsed < 3600 {
            format!("{}:{:02}", elapsed / 60, elapsed % 60)
        } else {
            format!(
                "{}:{:02}:{:02}",
                elapsed / 3600,
                elapsed / 60 % 60,
                elapsed % 60
            )
        }
        .into(),
    );
    let details = if let Some(start) = since {
        let secs = mosaic_core::util::now_ms().saturating_sub(start) / 1000;
        let ping = latency
            .map(|ms| format!("   ·   {ms} ms"))
            .unwrap_or_default();
        format!(
            "{:02}:{:02}:{:02}{ping}   ·   127.0.0.1:{}{}",
            secs / 3600,
            secs / 60 % 60,
            secs % 60,
            sh.get_port(),
            if kill == "armed" {
                "   ·   Kill Switch"
            } else {
                ""
            }
        )
    } else if kill == "blocking" {
        text(
            ru,
            "Kill Switch активен. Подключитесь или снимите блокировку.",
            "Kill switch active. Connect or release the block.",
        )
        .into()
    } else {
        match sh.get_mode().as_str() {
            "tun" => text(ru, "Трафик через TUN", "Route traffic via TUN").into(),
            "proxy" => format!("SOCKS5 / HTTP   ·   127.0.0.1:{}", sh.get_port()),
            _ => text(
                ru,
                "Системный прокси для поддерживаемых приложений",
                "System proxy for compatible apps",
            )
            .into(),
        }
    };
    sh.set_details(details.into());
    sh.set_up(bytes(ctl.stats.up.load(Relaxed)).into());
    sh.set_down(bytes(ctl.stats.down.load(Relaxed)).into());
    sh.set_count(ctl.stats.active_count().to_string().into());
    sh.get_revision() != format!("{revision}:{since:?}:{kill}").as_str()
}

#[derive(Clone)]
struct Bridge {
    ui: slint::Weak<Dashboard>,
    ctl: Arc<Controller>,
}
impl Bridge {
    fn cancel(&self) {
        self.ctl.cancel_site_check();
        self.ctl.cancel_pending_dns();
    }
    fn send(&self, cmd: &'static str, args: Value) {
        self.request(cmd, args, |_, _| {});
    }
    fn request(
        &self,
        cmd: &'static str,
        args: Value,
        done: impl FnOnce(&Dashboard, Value) + Send + 'static,
    ) {
        let Some(ui) = self.ui.upgrade() else { return };
        let sh = ui.global::<Shell>();
        if sh.get_busy() {
            return;
        }
        let quiet = cmd == "refresh";
        let ru = sh.get_ru();
        sh.set_busy(true);
        sh.set_connecting(matches!(cmd, "connect" | "startup"));
        sh.set_lit(2);
        sh.set_cancellable(matches!(cmd, "check_site" | "connect" | "startup"));
        sh.set_progress(text(ru, "Выполняется…", "Working…").into());
        let ctl = self.ctl.clone();
        let weak = self.ui.clone();
        let revision = sh
            .get_revision()
            .split(':')
            .next()
            .and_then(|v| v.parse::<u64>().ok());
        tokio::spawn(async move {
            let result = match cmd {
                "startup" => {
                    ctl.prepare_startup().await;
                    ctl.connect().await.map(|_| Value::Null)
                }
                "refresh" => Ok(Value::Null),
                "update_node" => match serde_json::from_value(args["node"].clone()) {
                    Ok(node) => ctl
                        .update_node_at(node, args["revision"].as_u64().or(revision))
                        .await
                        .map(|_| Value::Null),
                    Err(_) => Err("Invalid profile".into()),
                },
                "set_settings" => match serde_json::from_value(args["settings"].clone()) {
                    Ok(settings) => ctl
                        .set_settings_at(settings, revision)
                        .await
                        .map(|_| Value::Null),
                    Err(_) => Err("Invalid settings".into()),
                },
                "mode" => {
                    let mut settings = ctl.settings().await;
                    settings.mode = match args.as_str() {
                        Some("tun") => Mode::Tun,
                        Some("proxy") => Mode::Proxy,
                        _ => Mode::SystemProxy,
                    };
                    ctl.set_settings_at(settings, revision)
                        .await
                        .map(|_| Value::Null)
                }
                _ => mosaic_core::api::dispatch(&ctl, cmd, &args).await,
            };
            let snap = ctl.snapshot().await;
            let _ = weak.upgrade_in_event_loop(move |ui| {
                let sh = ui.global::<Shell>();
                sh.set_busy(false);sh.set_connecting(false);
                sh.set_cancellable(false);
                if sh.get_quitting() {
                    let _ = slint::quit_event_loop();
                    return;
                }
                refresh(&ui, &snap);
                telemetry(&ui, &ctl);
                if !quiet {
                    sh.set_error(result.is_err());
                }
                match result {
                    Ok(value) => {
                        if !quiet {
                            let message = if let (Some(a), Some(u)) = (value.get("added"), value.get("updated")) {
                                let errors = value["errors"].as_array().map_or(0, Vec::len);
                                sh.set_error(errors > 0);
                                if ru {
                                    format!("Добавлено: {a} · Обновлено: {u} · Предупреждений: {errors}")
                                } else {
                                    format!("Added: {a} · Updated: {u} · Warnings: {errors}")
                                }
                            } else if matches!(cmd, "startup" | "connect" | "disconnect" | "mode") {
                                String::new()
                            } else {
                                text(ru, "Готово", "Done").to_string()
                            };
                            sh.set_message(message.into());
                        }
                        done(&ui, value);
                    }
                    Err(e) => {
                        let msg = match e.as_str() {
                            "cancelled" => text(ru, "Отменено", "Cancelled").to_string(),
                            "invalid" => text(ru, "Проверьте адрес сайта", "Check the site address").to_string(),
                            "Profile changed. Reopen the editor." if ru => "Профиль изменился. Откройте редактор заново.".into(),
                            "Settings changed. Review the current values and retry." if ru => "Настройки изменились. Проверьте значения и повторите.".into(),
                            _ => mosaic_core::diag::redact(&e, &[]),
                        };
                        sh.set_message(msg.into());
                        if cmd == "startup" {
                            reveal(&ui);
                        }
                    }
                }
            });
        });
    }
    fn command(&self, cmd: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        let sh = ui.global::<Shell>();
        match cmd {
            "quit" => {
                if sh.get_busy() {
                    sh.set_quitting(true);
                    self.cancel();
                } else {
                    let _ = slint::quit_event_loop();
                }
            }
            "cancel" if ui.global::<MonitorState>().get_checking() => {
                ui.global::<MonitorState>().invoke_cancel()
            }
            "cancel" => self.cancel(),
            "connect" => self.send("connect", json!({})),
            "disconnect" => self.send("disconnect", json!({})),
            "release_kill_switch" => self.send("release_kill_switch", json!({})),
            "system_proxy" | "proxy" | "tun" if !sh.get_connected() => {
                self.send("mode", json!(cmd))
            }
            "xray" | "singbox" => self.request("update_engine", json!({"kind":cmd}), |ui, _| {
                ui.global::<Shell>().set_versions("".into())
            }),
            "reset_engines" => self.request("reset_engines", json!({}), |ui, _| {
                ui.global::<Shell>().set_versions("".into())
            }),
            "engine_versions" | "check_engine_updates" => {
                let check = cmd == "check_engine_updates";
                self.request(
                    if check {
                        "check_engine_updates"
                    } else {
                        "engine_versions"
                    },
                    json!({}),
                    move |ui, v| {
                        let lines = v
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(|e| {
                                let name = e["kind"].as_str().unwrap_or("—");
                                let version = e[if check { "current" } else { "version" }]
                                    .as_str()
                                    .unwrap_or("—");
                                if check {
                                    format!(
                                        "{name}    {version}   →   {}",
                                        e["latest"].as_str().unwrap_or("—")
                                    )
                                } else {
                                    format!("{name}    {version}")
                                }
                            })
                            .collect::<Vec<_>>();
                        ui.global::<Shell>().set_versions(lines.join("\n").into());
                    },
                );
            }
            _ => {}
        }
    }
}
fn reveal(ui: &Dashboard) {
    let _ = ui.show();
    ui.window().set_minimized(false);
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Some(instance) = single::acquire() else {
        return Ok(());
    };
    let ui = Dashboard::new()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .enable_all()
        .build()?;
    let _guard = rt.enter();
    let ctl = Arc::new(Controller::load().manual_selection_only());
    let initial = rt.block_on(ctl.snapshot());
    let bridge = Bridge {
        ui: ui.as_weak(),
        ctl: ctl.clone(),
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let tray = tray::Handle::new(&rt, tx.clone(), russian(&initial.settings.ui_language));
    single::listen(instance, move || {
        let _ = tx.send("show");
    });
    let sh = ui.global::<Shell>();
    sh.set_tray(tray.is_some());
    nodes::bind(&ui, &bridge);
    config::bind(&ui, &bridge);
    monitor::bind(&ui, &bridge);
    connections::bind(&ui, &ctl);
    let commands = bridge.clone();
    sh.on_command(move |cmd| commands.command(&cmd));
    let tests = bridge.clone();
    sh.on_test_route(move |id| tests.send("test_latency", json!({"ids":[id.as_str()]})));
    refresh(&ui, &initial);
    telemetry(&ui, &ctl);
    let auto = initial.settings.auto_connect;
    drop(initial);
    let close = bridge.clone();
    ui.window().on_close_requested(move || {
        if let Some(ui) = close.ui.upgrade() {
            let sh = ui.global::<Shell>();
            if sh.get_tray() && close.ctl.close_to_tray.load(Relaxed) {
                let _ = ui.hide();
            } else if sh.get_connected() || sh.get_busy() || sh.get_blocked() {
                sh.set_confirm_quit(true);
            } else {
                close.command("quit");
            }
        }
        slint::CloseRequestResponse::KeepWindowShown
    });
    if tray.is_none() || !std::env::args_os().any(|a| a == "--minimized") {
        ui.show()?;
    }
    let timer = Timer::default();
    let worker = bridge.clone();
    let mut icon = false;
    let mut slow = false;
    let mut route_refresh = std::time::Instant::now();
    let mut traffic = Traffic {
        previous: None,
        samples: [[0; 120]; 2],
    };
    timer.start(TimerMode::Repeated, Duration::from_millis(500), move || {
        let Some(ui) = worker.ui.upgrade() else {
            return;
        };
        let sh = ui.global::<Shell>();
        for cmd in rx.try_iter() {
            reveal(&ui);
            sh.set_confirm_quit(cmd == "confirm");
        }
        let shown = ui.window().is_visible() && !ui.window().is_minimized();
        sh.set_shown(shown);
        let m = ui.global::<MonitorState>();
        if m.get_checking() && (!ui.window().is_visible() || sh.get_page() != "check") {
            m.invoke_cancel();
        }
        slow = !slow;
        if slow {
            return;
        }
        let state = worker.ctl.desktop_status();
        if let Some(status) = state {
            let on = status.since.is_some() && !status.degraded && !status.partial;
            if on != icon {
                if let Some(handle) = &tray {
                    handle.update(on);
                }
                icon = on;
            }
        }
        if shown {
            let routes_due = sh.get_page() == "home"
                && sh.get_connected()
                && slint::Model::row_count(&sh.get_routes()) > 0
                && route_refresh.elapsed() >= Duration::from_secs(20);
            if (telemetry(&ui, &worker.ctl) || routes_due) && !sh.get_busy() {
                route_refresh = std::time::Instant::now();
                worker.send("refresh", json!({}));
            }
            if matches!(sh.get_page().as_str(), "conns" | "logs") {
                monitor::tick(&ui, &worker.ctl);
            }
        }
        if shown && sh.get_page() == "home" && sh.get_connected() {
            traffic.sample(&sh, &worker.ctl);
        } else if traffic.previous.take().is_some() {
            traffic.samples.fill([0; 120]);
            sh.set_sent(Default::default());
            sh.set_traffic(Default::default());
            sh.set_peak(Default::default());
            sh.set_upload_rate(Default::default());
            sh.set_download_rate(Default::default());
        }
    });
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let background = rt.spawn(ctl.clone().run_background_until(stopped));
    // Detect engine exits and TUN failures even when the window is hidden
    // or a subscription request is delaying the regular background checks.
    // Never abort check_session in the middle of restoring the system proxy.
    let (end_watch, mut end) = tokio::sync::oneshot::channel::<()>();
    let observer = ctl.clone();
    let watch = rt.spawn(async move {
        loop {
            tokio::select! {
                _ = &mut end => break,
                _ = tokio::time::sleep(Duration::from_secs(1)) => {
                    if observer.desktop_status().is_some_and(|s| s.since.is_some()) {
                        observer.is_connected().await;
                    }
                }
            }
        }
    });
    if auto {
        bridge.send("startup", json!({}));
    }
    let result = slint::run_event_loop_until_quit();
    timer.stop();
    let _ = stop.send(());
    let _ = end_watch.send(());
    rt.block_on(async {
        let _ = watch.await;
        let _ = background.await;
        ctl.disconnect().await;
    });
    result?;
    Ok(())
}
