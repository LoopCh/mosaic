// No console window in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod single;

use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;

use mosaic_core::controller::{EngineVersion, ImportSummary, Snapshot};
use mosaic_core::model::{EngineChoice, EngineKind, Rule, Settings};
use mosaic_core::updates::{AppUpdate, EngineUpdate};
use mosaic_core::stats::ConnView;
use mosaic_core::Controller;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::Emitter;
use tauri::tray::{TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, State, WindowEvent, Wry};

type Ctl<'a> = State<'a, Arc<Controller>>;

// ------------------------------------------------------------------ commands

#[tauri::command]
async fn snapshot(ctl: Ctl<'_>) -> Result<Snapshot, String> {
    Ok(ctl.snapshot().await)
}

#[tauri::command]
async fn connect(ctl: Ctl<'_>) -> Result<(), String> {
    ctl.connect().await
}

#[tauri::command]
async fn disconnect(ctl: Ctl<'_>) -> Result<(), String> {
    ctl.disconnect().await;
    Ok(())
}

#[tauri::command]
async fn import_text(ctl: Ctl<'_>, text: String) -> Result<ImportSummary, String> {
    ctl.import_text(&text).await
}

#[tauri::command]
async fn add_subscription(ctl: Ctl<'_>, url: String) -> Result<ImportSummary, String> {
    ctl.add_subscription(&url).await
}

#[tauri::command]
async fn update_subscriptions(ctl: Ctl<'_>) -> Result<ImportSummary, String> {
    Ok(ctl.update_all_subscriptions().await)
}

#[tauri::command]
async fn update_subscription(ctl: Ctl<'_>, url: String) -> Result<ImportSummary, String> {
    ctl.update_subscription(&url).await
}

#[tauri::command]
async fn remove_subscription(ctl: Ctl<'_>, url: String) -> Result<(), String> {
    ctl.remove_subscription(&url).await
}

#[tauri::command]
async fn remove_node(ctl: Ctl<'_>, id: String) -> Result<(), String> {
    ctl.remove_node(&id).await
}

#[tauri::command]
async fn select_node(ctl: Ctl<'_>, id: String) -> Result<(), String> {
    ctl.select_node(&id).await
}

#[tauri::command]
async fn update_node(ctl: Ctl<'_>, node: mosaic_core::model::Node) -> Result<(), String> {
    ctl.update_node(node).await
}

#[tauri::command]
async fn set_node_engine(ctl: Ctl<'_>, id: String, engine: EngineChoice) -> Result<(), String> {
    ctl.set_node_engine(&id, engine).await
}

#[tauri::command]
async fn check_site(
    ctl: Ctl<'_>,
    request: mosaic_core::site_check::Request,
) -> Result<mosaic_core::site_check::Report, String> {
    ctl.check_site(request).await
}

#[tauri::command]
fn cancel_site_check(ctl: Ctl<'_>) {
    ctl.cancel_site_check();
}

#[tauri::command]
async fn preview_route(
    ctl: Ctl<'_>,
    request: mosaic_core::controller::RoutePreviewRequest,
) -> Result<mosaic_core::hub::RoutePreview, String> {
    ctl.preview_route(request).await
}

#[tauri::command]
async fn set_rules(ctl: Ctl<'_>, rules: Vec<Rule>, final_target: String) -> Result<(), String> {
    ctl.set_rules(rules, final_target).await
}

#[tauri::command]
async fn set_settings(ctl: Ctl<'_>, settings: Settings) -> Result<(), String> {
    ctl.set_settings(settings).await
}

#[tauri::command]
async fn check_engine_updates(ctl: Ctl<'_>) -> Result<Vec<EngineUpdate>, String> {
    Ok(ctl.check_engine_updates().await)
}

#[tauri::command]
async fn update_engine(ctl: Ctl<'_>, kind: EngineKind) -> Result<String, String> {
    ctl.update_engine(kind).await
}

#[tauri::command]
async fn reset_engines(ctl: Ctl<'_>) -> Result<(), String> {
    ctl.reset_engines().await
}

#[tauri::command]
async fn check_app_update(ctl: Ctl<'_>) -> Result<Option<AppUpdate>, String> {
    Ok(ctl.check_app_update().await)
}

/// Download the new installer, start it and quit so it can replace the files.
#[tauri::command]
async fn install_app_update(app: AppHandle, ctl: Ctl<'_>) -> Result<(), String> {
    let installer = ctl.download_app_update().await?;
    ctl.disconnect().await;
    std::process::Command::new(&installer).spawn().map_err(|e| format!("cannot start the installer: {e}"))?;
    app.exit(0);
    Ok(())
}

/// Open a release page in the browser (Linux: no installer, the banner links to the release).
#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    if !url.starts_with("https://github.com/") {
        return Err("only GitHub release pages can be opened".into());
    }
    #[cfg(windows)]
    let r = std::process::Command::new("explorer").arg(&url).spawn();
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(&url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let r = std::process::Command::new("xdg-open").arg(&url).spawn();
    r.map(|_| ()).map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_smart(ctl: Ctl<'_>, on: bool) -> Result<(), String> {
    ctl.set_smart(on).await
}

#[tauri::command]
async fn test_latency(ctl: Ctl<'_>, ids: Option<Vec<String>>) -> Result<(), String> {
    ctl.test_nodes(ids.as_deref()).await
}

#[tauri::command]
fn log_entries(ctl: Ctl<'_>, since: u64) -> Vec<mosaic_core::util::LogEntry> {
    ctl.log_entries(since)
}

/// The diagnostic report: saved to Downloads, and the text for the clipboard.
#[tauri::command]
async fn diagnostics(ctl: Ctl<'_>) -> Result<serde_json::Value, String> {
    let (path, text) = ctl.save_diagnostics().await?;
    Ok(serde_json::json!({ "text": text, "path": path }))
}

/// Open the logs folder or the folder the report was saved to.
#[tauri::command]
fn open_folder(ctl: Ctl<'_>, which: String) -> Result<(), String> {
    let dir = match which.as_str() {
        "logs" => ctl.logs_dir(),
        "downloads" => mosaic_core::diag::downloads_dir(&ctl.logs_dir()),
        _ => return Err("unknown folder".into()),
    };
    mosaic_core::diag::open_folder(&dir)
}

#[tauri::command]
async fn release_kill_switch(ctl: Ctl<'_>) -> Result<(), String> {
    ctl.release_kill_switch().await
}

#[tauri::command]
fn progress(ctl: Ctl<'_>) -> mosaic_core::controller::Progress {
    ctl.progress()
}

#[tauri::command]
async fn connections(ctl: Ctl<'_>) -> Result<Vec<ConnView>, String> {
    Ok(ctl.connections())
}

#[tauri::command]
async fn logs(ctl: Ctl<'_>) -> Result<Vec<String>, String> {
    Ok(ctl.logs())
}

#[tauri::command]
async fn engine_versions(ctl: Ctl<'_>) -> Result<Vec<EngineVersion>, String> {
    Ok(ctl.engine_versions().await)
}

// ------------------------------------------------------------------ tray

struct Labels {
    auto: &'static str,
    open: &'static str,
    connect: &'static str,
    disconnect: &'static str,
    nodes: &'static str,
    quit: &'static str,
    on: &'static str,
    off: &'static str,
    weak: &'static str,
    partial: &'static str,
    blocked: &'static str,
}

fn labels(ui_language: &str) -> Labels {
    let ru = match ui_language {
        "ru" => true,
        "en" => false,
        _ => mosaic_core::sys::ui_lang_is_ru(),
    };
    if ru {
        Labels { auto: "Авто (самый быстрый)", open: "Открыть Mosaic", connect: "Подключить", disconnect: "Отключить", nodes: "Узлы", quit: "Выход", on: "подключено", off: "отключено", weak: "сервер не отвечает", partial: "подключено, узел из правил не отвечает", blocked: "интернет заблокирован (kill switch)" }
    } else {
        Labels { auto: "Auto (fastest)", open: "Open Mosaic", connect: "Connect", disconnect: "Disconnect", nodes: "Nodes", quit: "Quit", on: "connected", off: "disconnected", weak: "the server does not answer", partial: "connected, a node used by rules does not answer", blocked: "internet blocked (kill switch)" }
    }
}

/// Where the window was when it went to the tray: a new one opens in the same place.
static LAST_GEOMETRY: std::sync::Mutex<Option<(tauri::PhysicalPosition<i32>, tauri::PhysicalSize<u32>, bool)>> = std::sync::Mutex::new(None);

fn icon_image(st: u8) -> tauri::image::Image<'static> {
    let rgba: &'static [u8] = match st {
        2 => include_bytes!("../icons/state/busy-64.rgba"),
        3 => include_bytes!("../icons/state/on-64.rgba"),
        _ => include_bytes!("../icons/state/off-64.rgba"),
    };
    tauri::image::Image::new(rgba, 64, 64)
}

/// The window exists only while it is open. In the tray there is no window at all — and no
/// WebView2 / WebKitGTK behind it (hundreds of MB and a GPU process kept busy for nothing);
/// the VPN does not need it. A click on the tray icon builds it again in a fraction of a second.
fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        reveal(&w);
        return;
    }
    // Building a WebView2 window inside an event handler (tray click, menu) deadlocks on
    // Windows: build it from another thread. One at a time — a double click opens one window.
    static OPENING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if OPENING.swap(true, Relaxed) {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        if let Some(w) = build_main(&app) {
            reveal(&w);
        }
        OPENING.store(false, Relaxed);
    });
}

fn reveal(w: &tauri::WebviewWindow) {
    let _ = w.show();
    let _ = w.unminimize();
    let _ = w.set_focus();
    let _ = w.emit("mosaic://visible", true);
}

fn build_main(app: &AppHandle) -> Option<tauri::WebviewWindow> {
    if let Some(w) = app.get_webview_window("main") {
        return Some(w);
    }
    let cfg = app.config().app.windows.iter().find(|w| w.label == "main").cloned()?;
    let w = match tauri::WebviewWindowBuilder::from_config(app, &cfg).and_then(|b| b.build()) {
        Ok(w) => w,
        Err(e) => {
            app.state::<Arc<Controller>>().logs.error(format!("[app] cannot open the window: {e}"));
            return None;
        }
    };
    if let Some((pos, size, maximized)) = *LAST_GEOMETRY.lock().unwrap() {
        let _ = w.set_size(size);
        let _ = w.set_position(pos);
        if maximized {
            let _ = w.maximize();
        }
    }
    let _ = w.set_icon(icon_image(ICON_STATE.load(Relaxed)));
    Some(w)
}

/// Windows menus treat '&' as a mnemonic marker.
fn menu_text(s: &str) -> String {
    s.replace('&', "&&")
}

fn build_menu(app: &AppHandle, snap: &Snapshot) -> tauri::Result<Menu<Wry>> {
    let l = labels(&snap.settings.ui_language);
    let menu = Menu::new(app)?;
    menu.append(&MenuItem::with_id(app, "show", l.open, true, None::<&str>)?)?;
    let toggle = if snap.status.connected { l.disconnect } else { l.connect };
    menu.append(&MenuItem::with_id(app, "toggle", toggle, !snap.nodes.is_empty(), None::<&str>)?)?;
    if !snap.nodes.is_empty() {
        let sub = Submenu::with_id(app, "nodes", l.nodes, true)?;
        let smart = snap.settings.smart_connect;
        sub.append(&CheckMenuItem::with_id(app, "auto", l.auto, true, smart, None::<&str>)?)?;
        sub.append(&PredefinedMenuItem::separator(app)?)?;
        for n in snap.nodes.iter().take(40) {
            let checked = !smart && snap.selected.as_deref() == Some(n.node.id.as_str());
            let text = menu_text(&format!("{}  ·  {}", n.node.name, n.summary));
            sub.append(&CheckMenuItem::with_id(app, format!("node:{}", n.node.id), text, true, checked, None::<&str>)?)?;
        }
        menu.append(&sub)?;
    }
    menu.append(&PredefinedMenuItem::separator(app)?)?;
    menu.append(&MenuItem::with_id(app, "quit", l.quit, true, None::<&str>)?)?;
    Ok(menu)
}

/// Tray and window (taskbar) icon by state: grey — off, amber — connecting or the node
/// does not answer, colour — connected.
#[derive(Clone, Copy, PartialEq)]
enum IconState {
    Off = 1,
    Busy = 2,
    On = 3,
}

static ICON_STATE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

fn set_state_icon(app: &AppHandle, st: IconState) {
    if ICON_STATE.swap(st as u8, Relaxed) == st as u8 {
        return;
    }
    let img = icon_image(st as u8);
    if let Some(tray) = app.tray_by_id("main") {
        let _ = tray.set_icon(Some(img.clone()));
    }
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.set_icon(img);
    }
}

/// Update icon and tooltip; rebuild the menu only when something it shows changed.
async fn refresh_tray(app: &AppHandle, ctl: &Controller, last: &str) -> String {
    // Connect holds the controller while it works: show "busy" before waiting for it.
    if ctl.progress().step.is_some() {
        set_state_icon(app, IconState::Busy);
    }
    let snap = ctl.snapshot().await;
    // A node that rules send traffic to does not answer: some sites do not work — yellow too.
    let route_down = snap.status.routes.iter().filter(|r| !r.main && r.state == "down").map(|r| r.name.clone()).collect::<Vec<_>>();
    set_state_icon(
        app,
        match (snap.status.connected, snap.status.health.state) {
            (false, _) if snap.status.kill_switch == "blocking" => IconState::Busy,
            (false, _) => IconState::Off,
            (true, "degraded") => IconState::Busy,
            (true, _) if !route_down.is_empty() => IconState::Busy,
            (true, _) => IconState::On,
        },
    );
    let selected = snap.selected.clone().unwrap_or_default();
    let sel_name = snap.nodes.iter().find(|n| n.node.id == selected).map(|n| n.node.name.clone()).unwrap_or_default();
    let sig = format!(
        "{}|{}|{}|{}|{}",
        snap.settings.smart_connect,
        snap.status.connected,
        selected,
        snap.settings.ui_language,
        snap.nodes.iter().map(|n| format!("{}:{}", n.node.id, n.node.name)).collect::<Vec<_>>().join(",")
    );
    if let Some(tray) = app.tray_by_id("main") {
        let l = labels(&snap.settings.ui_language);
        let state = match (snap.status.connected, snap.status.health.state) {
            (false, _) if snap.status.kill_switch == "blocking" => l.blocked,
            (false, _) => l.off,
            (true, "degraded") => l.weak,
            (true, _) if !route_down.is_empty() => l.partial,
            (true, _) => l.on,
        };
        let mut tip = format!("Mosaic — {state}");
        if !sel_name.is_empty() {
            tip.push_str(" · ");
            tip.push_str(&sel_name);
        }
        if !route_down.is_empty() {
            tip.push_str(" · ✕ ");
            tip.push_str(&route_down.join(", "));
        }
        let tip: String = tip.chars().take(120).collect();
        let _ = tray.set_tooltip(Some(tip));
        if sig != last {
            if let Ok(menu) = build_menu(app, &snap) {
                let _ = tray.set_menu(Some(menu));
            }
        }
    }
    sig
}

fn on_menu(app: &AppHandle, id: &str) {
    let ctl = app.state::<Arc<Controller>>().inner().clone();
    match id {
        "show" => show_main(app),
        "quit" => app.exit(0),
        "auto" => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                let on = !ctl.settings().await.smart_connect;
                let _ = ctl.set_smart(on).await; // The controller logs persistence errors.
                refresh_tray(&app, &ctl, "").await;
            });
        }
        "toggle" => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                if ctl.is_connected().await {
                    ctl.disconnect().await;
                } else if let Err(e) = ctl.connect().await {
                    ctl.logs.push(format!("[tray] connect failed: {e}"));
                    show_main(&app);
                }
                refresh_tray(&app, &ctl, "").await;
            });
        }
        other => {
            if let Some(node) = other.strip_prefix("node:") {
                let (node, app) = (node.to_string(), app.clone());
                tauri::async_runtime::spawn(async move {
                    if let Err(e) = ctl.select_node(&node).await {
                        ctl.logs.push(format!("[tray] {e}"));
                    }
                    refresh_tray(&app, &ctl, "").await;
                });
            }
        }
    }
}

// ------------------------------------------------------------------ main

fn main() {
    // The uninstaller (or the user) lifts the kill switch: remove its filters and quit.
    if std::env::args().any(|a| a == "--unblock") {
        #[cfg(windows)]
        let _ = mosaic_core::wfp::killswitch_remove();
        let _ = std::fs::remove_file(mosaic_core::store::data_dir().join("killswitch.armed"));
        return;
    }
    // Another Mosaic is already running: it shows its window, we quit.
    let Some(instance) = single::acquire() else { return };
    let ctl = Arc::new(Controller::load());
    let on_exit = ctl.clone();
    tauri::Builder::default()
        .manage(ctl)
        .invoke_handler(tauri::generate_handler![
            snapshot,
            progress,
            release_kill_switch,
            log_entries,
            diagnostics,
            open_folder,
            connect,
            disconnect,
            import_text,
            add_subscription,
            update_subscriptions,
            update_subscription,
            remove_subscription,
            remove_node,
            select_node,
            set_node_engine,
            update_node,
            set_rules,
            preview_route,
            check_site,
            cancel_site_check,
            set_settings,
            set_smart,
            check_engine_updates,
            update_engine,
            reset_engines,
            check_app_update,
            install_app_update,
            open_url,
            test_latency,
            connections,
            logs,
            engine_versions
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let for_second_launch = handle.clone();
            single::listen(instance, move || show_main(&for_second_launch));
            // Autostart passes --minimized: stay in the tray.
            if !std::env::args().any(|a| a == "--minimized") {
                show_main(&handle);
            }
            let icon = tauri::image::Image::new(include_bytes!("../icons/state/off-64.rgba"), 64, 64);
            TrayIconBuilder::with_id("main")
                .icon(icon)
                .tooltip("Mosaic")
                .on_menu_event(|app, event| on_menu(app, event.id().as_ref()))
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::DoubleClick { .. } = event {
                        show_main(tray.app_handle());
                    }
                })
                .build(app)?;

            let ctl = app.state::<Arc<Controller>>().inner().clone();
            // Smart Connect + scheduled subscription refresh.
            tauri::async_runtime::spawn(ctl.clone().run_background());
            tauri::async_runtime::spawn(async move {
                if ctl.settings().await.auto_connect {
                    set_state_icon(&handle, IconState::Busy);
                    ctl.prepare_startup().await;
                    if let Err(e) = ctl.connect().await {
                        ctl.logs.push(format!("[app] auto-connect failed: {e}"));
                        show_main(&handle);
                    }
                }
                let mut last = String::new();
                loop {
                    last = refresh_tray(&handle, &ctl, &last).await;
                    tokio::time::sleep(Duration::from_millis(700)).await;
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { .. } = event {
                let ctl = window.state::<Arc<Controller>>();
                if window.label() == "main" && ctl.close_to_tray.load(Relaxed) {
                    // To the tray: the window closes for real (see `show_main`); the app stays,
                    // `ExitRequested` below keeps it running. Remember where it was.
                    if let (Ok(pos), Ok(size)) = (window.outer_position(), window.inner_size()) {
                        let maximized = window.is_maximized().unwrap_or(false);
                        let keep = if maximized { LAST_GEOMETRY.lock().unwrap().map(|(p, s, _)| (p, s)).unwrap_or((pos, size)) } else { (pos, size) };
                        *LAST_GEOMETRY.lock().unwrap() = Some((keep.0, keep.1, maximized));
                    }
                }
            }
            // Minimized or restored (the taskbar): the same for the page.
            if let WindowEvent::Resized(_) = event {
                if window.label() == "main" {
                    let shown = window.is_visible().unwrap_or(true) && !window.is_minimized().unwrap_or(false);
                    let _ = window.emit("mosaic://visible", shown);
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("failed to start Mosaic")
        .run(move |app, event| {
            // The last window closed: with "close to tray" Mosaic lives on in the tray.
            // `app.exit(…)` (Quit, update) passes a code and is not stopped.
            if let tauri::RunEvent::ExitRequested { code: None, api, .. } = &event {
                if app.state::<Arc<Controller>>().close_to_tray.load(Relaxed) {
                    api.prevent_exit();
                }
            }
            if let tauri::RunEvent::Exit = event {
                // Restore the system proxy, remove WFP filters and stop engines.
                tauri::async_runtime::block_on(on_exit.disconnect());
            }
        });
}
