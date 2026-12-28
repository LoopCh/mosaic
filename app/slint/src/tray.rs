use std::sync::mpsc::Sender;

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
    use ksni::{menu::StandardItem, TrayMethods};
    pub struct Tray {
        tx: Sender<&'static str>,
        online: bool,
        ru: bool,
    }
    impl ksni::Tray for Tray {
        fn id(&self) -> String {
            "mosaic".into()
        }
        fn title(&self) -> String {
            "Mosaic".into()
        }
        fn activate(&mut self, _: i32, _: i32, _: Option<String>) {
            let _ = self.tx.send("show");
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
            [
                ("Mosaic", "show"),
                (if self.ru { "Выход…" } else { "Quit…" }, "confirm"),
            ]
            .into_iter()
            .map(|(label, cmd)| {
                StandardItem {
                    label: label.into(),
                    activate: Box::new(move |this: &mut Self, _| {
                        let _ = this.tx.send(cmd);
                    }),
                    ..Default::default()
                }
                .into()
            })
            .collect()
        }
    }
    pub struct Handle(ksni::Handle<Tray>);
    impl Handle {
        pub fn new(
            rt: &tokio::runtime::Runtime,
            tx: Sender<&'static str>,
            ru: bool,
        ) -> Option<Self> {
            rt.block_on(async {
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    Tray {
                        tx,
                        online: false,
                        ru,
                    }
                    .spawn(),
                )
                .await
                .ok()?
                .ok()
                .map(Self)
            })
        }
        pub fn update(&self, online: bool) {
            let handle = self.0.clone();
            tokio::spawn(async move {
                handle.update(|t| t.online = online).await;
            });
        }
    }
}
#[cfg(windows)]
mod platform {
    use super::*;
    use tray_icon::{
        menu::{Menu, MenuEvent, MenuItem},
        Icon, TrayIcon, TrayIconBuilder, TrayIconEvent,
    };
    pub struct Handle(TrayIcon);
    impl Handle {
        pub fn new(
            _rt: &tokio::runtime::Runtime,
            tx: Sender<&'static str>,
            ru: bool,
        ) -> Option<Self> {
            let menu = Menu::new();
            let show = MenuItem::new("Mosaic", true, None);
            let quit = MenuItem::new(if ru { "Выход…" } else { "Quit…" }, true, None);
            menu.append_items(&[&show, &quit]).ok()?;
            let id = quit.id().clone();
            let events = tx.clone();
            MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event: MenuEvent| {
                let _ = events.send(if event.id == id { "confirm" } else { "show" });
            })));
            TrayIconEvent::set_event_handler(Some(move |event| {
                if matches!(event, TrayIconEvent::DoubleClick { .. }) {
                    let _ = tx.send("show");
                }
            }));
            TrayIconBuilder::new()
                .with_tooltip("Mosaic")
                .with_icon(Icon::from_rgba(icon(false), 64, 64).ok()?)
                .with_menu(Box::new(menu))
                .build()
                .ok()
                .map(Self)
        }
        pub fn update(&self, online: bool) {
            if let Ok(ic) = Icon::from_rgba(icon(online), 64, 64) {
                let _ = self.0.set_icon(Some(ic));
            }
        }
    }
}
pub use platform::Handle;
