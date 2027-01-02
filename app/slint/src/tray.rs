use mosaic_core::controller::Snapshot;
use std::sync::mpsc::Sender;

#[derive(Clone, PartialEq)]
struct NodeItem {
    command: String,
    label: String,
    checked: bool,
}

#[derive(Clone, Default, PartialEq)]
struct MenuState {
    ru: bool,
    connected: bool,
    nodes: Vec<NodeItem>,
}

impl MenuState {
    fn new(snap: &Snapshot, ru: bool) -> Self {
        // Keep only display data and commands in the tray, never the full snapshot.
        let mut nodes = Vec::new();
        for n in &snap.nodes {
            let checked = snap.selected.as_ref() == Some(&n.node.id);
            if nodes.len() == 40 {
                if !checked {
                    continue;
                }
                // Keep the selected node visible even in a long subscription.
                nodes.pop();
            }
            nodes.push(NodeItem {
                command: format!("node:{}", n.node.id),
                label: format!("{}  ·  {}", crate::safe_name(&n.node.name), n.summary)
                    .replace(char::is_control, " "),
                checked,
            });
        }
        Self {
            ru,
            connected: snap.status.connected,
            nodes,
        }
    }

    fn text(&self, ru: &'static str, en: &'static str) -> &'static str {
        if self.ru {
            ru
        } else {
            en
        }
    }

    fn toggle(&self) -> (&'static str, &'static str) {
        if self.connected {
            (self.text("Отключить", "Disconnect"), "disconnect")
        } else {
            (self.text("Подключить", "Connect"), "connect")
        }
    }
}

fn icon(online: bool) -> Vec<u8> {
    if online {
        include_bytes!("../../src-tauri/icons/state/on-64.rgba").to_vec()
    } else {
        include_bytes!("../../src-tauri/icons/state/off-64.rgba").to_vec()
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use ksni::{
        menu::{CheckmarkItem, StandardItem, Submenu},
        MenuItem, TrayMethods,
    };
    use tokio::sync::watch;

    struct Tray {
        tx: Sender<String>,
        online: bool,
        menu: MenuState,
    }

    impl Tray {
        fn action(label: &str, cmd: &'static str, enabled: bool) -> MenuItem<Self> {
            StandardItem {
                label: label.into(),
                enabled,
                activate: Box::new(move |this: &mut Self, _| {
                    let _ = this.tx.send(cmd.into());
                }),
                ..Default::default()
            }
            .into()
        }
    }
    impl ksni::Tray for Tray {
        fn id(&self) -> String {
            "mosaic".into()
        }
        fn title(&self) -> String {
            "Mosaic".into()
        }
        fn activate(&mut self, _: i32, _: i32, _: Option<String>) {
            let _ = self.tx.send("show".into());
        }
        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            let mut data = icon(self.online);
            for pixel in data.chunks_exact_mut(4) {
                pixel.rotate_right(1);
            }
            vec![ksni::Icon {
                width: 64,
                height: 64,
                data,
            }]
        }
        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            let m = &self.menu;
            let (label, cmd) = m.toggle();
            let mut items = vec![
                Self::action(m.text("Открыть Mosaic", "Open Mosaic"), "show", true),
                Self::action(label, cmd, m.connected || !m.nodes.is_empty()),
            ];
            if !m.nodes.is_empty() {
                let submenu = m
                    .nodes
                    .iter()
                    .map(|node| {
                        let command = node.command.clone();
                        CheckmarkItem {
                            label: node.label.replace('_', "__"),
                            checked: node.checked,
                            activate: Box::new(move |this: &mut Self, _| {
                                let _ = this.tx.send(command.clone());
                            }),
                            ..Default::default()
                        }
                        .into()
                    })
                    .collect();
                items.push(
                    Submenu {
                        label: m.text("Узлы", "Nodes").into(),
                        submenu,
                        ..Default::default()
                    }
                    .into(),
                );
            }
            items.push(MenuItem::Separator);
            items.push(Self::action(m.text("Выход…", "Quit…"), "confirm", true));
            items
        }
    }
    pub struct Handle(watch::Sender<(bool, MenuState)>);
    impl Handle {
        pub fn new(rt: &tokio::runtime::Runtime, tx: Sender<String>, ru: bool) -> Option<Self> {
            let menu = MenuState {
                ru,
                ..Default::default()
            };
            let (state, mut changes) = watch::channel((false, menu.clone()));
            let handle = rt.block_on(async {
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    Tray {
                        tx,
                        online: false,
                        menu,
                    }
                    .spawn(),
                )
                .await
                .ok()?
                .ok()
            })?;
            // Serialize D-Bus updates and coalesce changes while the host is busy.
            rt.spawn(async move {
                while changes.changed().await.is_ok() {
                    let (online, menu) = changes.borrow_and_update().clone();
                    let result = handle
                        .update(|tray| {
                            tray.online = online;
                            tray.menu = menu;
                        })
                        .await;
                    if result.is_none() {
                        break;
                    }
                }
            });
            Some(Self(state))
        }
        pub fn update(&self, online: bool) {
            self.0.send_modify(|state| state.0 = online);
        }

        pub fn refresh(&self, snap: &Snapshot, ru: bool) {
            let menu = MenuState::new(snap, ru);
            self.0.send_if_modified(|(_, current)| {
                if *current == menu {
                    return false;
                }
                *current = menu;
                true
            });
        }
    }
}
#[cfg(windows)]
mod platform {
    use super::*;
    use std::{cell::RefCell, sync::Arc};
    use tray_icon::{
        menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu},
        Icon, TrayIcon, TrayIconBuilder, TrayIconEvent,
    };

    fn build_menu(m: &MenuState) -> Option<(Menu, Vec<CheckMenuItem>)> {
        let menu = Menu::new();
        let show = MenuItem::with_id(
            "mosaic:show",
            m.text("Открыть Mosaic", "Open Mosaic"),
            true,
            None,
        );
        let (label, cmd) = m.toggle();
        let toggle = MenuItem::with_id(
            format!("mosaic:{cmd}"),
            label,
            m.connected || !m.nodes.is_empty(),
            None,
        );
        menu.append_items(&[&show, &toggle]).ok()?;
        let mut checks = Vec::new();
        if !m.nodes.is_empty() {
            let sub = Submenu::new(m.text("Узлы", "Nodes"), true);
            for node in &m.nodes {
                let item = CheckMenuItem::with_id(
                    format!("mosaic:{}", node.command),
                    node.label.replace('&', "&&"),
                    true,
                    node.checked,
                    None,
                );
                sub.append(&item).ok()?;
                checks.push(item);
            }
            menu.append(&sub).ok()?;
        }
        let quit = MenuItem::with_id("mosaic:confirm", m.text("Выход…", "Quit…"), true, None);
        menu.append_items(&[&PredefinedMenuItem::separator(), &quit])
            .ok()?;
        Some((menu, checks))
    }

    pub struct Handle {
        tray: TrayIcon,
        current: RefCell<(MenuState, Vec<CheckMenuItem>)>,
    }

    impl Handle {
        pub fn new(_rt: &tokio::runtime::Runtime, tx: Sender<String>, ru: bool) -> Option<Self> {
            let state = MenuState {
                ru,
                ..Default::default()
            };
            let (menu, checks) = build_menu(&state)?;
            let tray = TrayIconBuilder::new()
                .with_tooltip("Mosaic")
                .with_icon(Icon::from_rgba(icon(false), 64, 64).ok()?)
                .with_menu(Box::new(menu))
                .with_menu_on_left_click(false)
                .build()
                .ok()?;
            let events = tx.clone();
            MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
                if let Some(cmd) = event.id.as_ref().strip_prefix("mosaic:") {
                    let _ = events.send(cmd.into());
                }
            })));
            TrayIconEvent::set_event_handler(Some(move |event| {
                if matches!(event, TrayIconEvent::DoubleClick { .. }) {
                    let _ = tx.send("show".into());
                }
            }));
            Some(Self {
                tray,
                current: RefCell::new((state, checks)),
            })
        }

        pub fn update(&self, online: bool) {
            if let Ok(ic) = Icon::from_rgba(icon(online), 64, 64) {
                let _ = self.tray.set_icon(Some(ic));
            }
        }

        pub fn refresh(&self, snap: &Snapshot, ru: bool) {
            let next = MenuState::new(snap, ru);
            let current = self.current.borrow();
            if current.0 == next {
                // Windows toggles a check on click, even when selection fails.
                for (item, node) in current.1.iter().zip(&next.nodes) {
                    if item.is_checked() != node.checked {
                        item.set_checked(node.checked);
                    }
                }
                return;
            }
            drop(current);
            if let Some((menu, checks)) = build_menu(&next) {
                self.tray.set_menu(Some(Box::new(menu)));
                self.current.replace((next, checks));
            }
        }
    }
}
pub use platform::Handle;
