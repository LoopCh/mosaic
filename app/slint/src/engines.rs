use crate::{json, Bridge, EngineRow, Shell, Snapshot};
use slint::{ComponentHandle, Model, ModelRc, VecModel};

pub fn refresh(sh: &Shell<'_>, snap: &Snapshot) {
    let old = sh.get_engines();
    let rows = snap
        .engines
        .iter()
        .map(|engine| {
            let kind = engine.kind.slug();
            let path = engine.path.as_deref().unwrap_or_default();
            let cached = old
                .iter()
                .find(|r| r.kind == kind && r.path == path)
                .unwrap_or_default();
            EngineRow {
                kind: kind.into(),
                name: engine.name.into(),
                path: path.into(),
                running: engine.running,
                supported: snap
                    .nodes
                    .iter()
                    .filter(|n| n.supported.contains(&engine.kind))
                    .count() as i32,
                nodes: engine.nodes as i32,
                pids: engine
                    .pids
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
                    .into(),
                ..cached
            }
        })
        .collect::<Vec<_>>();
    sh.set_engines(ModelRc::new(VecModel::from(rows)));
}

fn fetch(bridge: &Bridge, check: bool, reset: bool) {
    bridge.request(
        if check {
            "check_engine_updates"
        } else {
            "engine_versions"
        },
        json!({}),
        move |ui, result| {
            let sh = ui.global::<Shell>();
            let mut rows: Vec<_> = sh.get_engines().iter().collect();
            for row in &mut rows {
                if reset || check {
                    row.checked = false;
                    row.error = Default::default();
                    row.latest = Default::default();
                }
                let Some(v) = result.as_array().and_then(|list| {
                    list.iter()
                        .find(|v| v["kind"].as_str() == Some(row.kind.as_str()))
                }) else {
                    continue;
                };
                row.version = v[if check { "current" } else { "version" }]
                    .as_str()
                    .unwrap_or("—")
                    .into();
                if check {
                    row.checked = true;
                    if let Some(error) = v["error"].as_str() {
                        row.error = mosaic_core::diag::redact(error, &[]).into();
                    } else if v["available"] == true {
                        row.latest = v["latest"].as_str().unwrap_or_default().into();
                    }
                }
            }
            sh.set_engines(ModelRc::new(VecModel::from(rows)));
        },
    );
}

pub fn versions(bridge: &Bridge) {
    fetch(bridge, false, false)
}

pub fn command(bridge: &Bridge, cmd: &str) {
    if cmd == "check_engine_updates" {
        fetch(bridge, true, false);
        return;
    }
    let next = bridge.clone();
    let (op, args) = if cmd == "reset_engines" {
        ("reset_engines", json!({}))
    } else {
        ("update_engine", json!({"kind":cmd}))
    };
    bridge.request(op, args, move |_, _| fetch(&next, false, true));
}
