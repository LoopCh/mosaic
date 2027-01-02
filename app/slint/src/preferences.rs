//! Slint-only preferences. Never persist search terms, node IDs or traffic data.
use crate::{Dashboard, NodesState, Shell, TrafficState};
use mosaic_core::util::now_ms;
use serde_json::{json, Value};
use slint::ComponentHandle;
use std::{fs, io::Write, path::Path};

fn page(v: &Value, now: u64) -> &str {
    match v["page"].as_str() {
        Some(p @ ("nodes" | "conns" | "rules" | "settings" | "engines" | "logs" | "check"))
            if v["at"]
                .as_u64()
                .and_then(|at| now.checked_sub(at))
                .is_some_and(|age| age < 1_800_000) =>
        {
            p
        }
        _ => "home",
    }
}

pub fn restore(ui: &Dashboard, path: &Path) {
    let t = ui.global::<TrafficState>();
    t.set_group(1);
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() < 1024) {
        return;
    }
    let Some(v) = fs::read(path)
        .ok()
        .and_then(|s| serde_json::from_slice::<Value>(&s).ok())
    else {
        return;
    };
    let index = |k: &str, max: u64, default: u64| {
        v[k].as_u64().filter(|n| *n <= max).unwrap_or(default) as i32
    };
    t.set_group(index("group", 4, 1));
    t.set_view(index("view", 2, 0));
    ui.global::<NodesState>()
        .set_sort_index(index("sort", 2, 0));
    ui.global::<Shell>().set_page(page(&v, now_ms()).into());
}

pub fn save(ui: &Dashboard, path: &Path) {
    let t = ui.global::<TrafficState>();
    let v = json!({"at":now_ms(),"page":ui.global::<Shell>().get_page().as_str(),
        "group":t.get_group(),"view":t.get_view(),"sort":ui.global::<NodesState>().get_sort_index()});
    let temp = path.with_extension(format!("{}.tmp", std::process::id()));
    let Ok(mut f) = fs::File::create_new(&temp) else {
        return;
    };
    let wrote = f.write_all(v.to_string().as_bytes());
    drop(f);
    if wrote.is_err() || fs::rename(&temp, path).is_err() {
        let _ = fs::remove_file(temp);
    }
}

#[test]
fn restore_only_recent_known_views() {
    let v = json!({"page":"nodes","at":1});
    assert_eq!(page(&v, 2), "nodes");
    assert_eq!(page(&v, 0), "home");
    assert_eq!(page(&v, 1_800_001), "home");
    assert_eq!(page(&json!({"page":"quit","at":1}), 2), "home");
}
