#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::rc::Rc;

slint::slint! {
    #[edition = "1.19"]
    export { Dashboard } from "ui.slint";
}

// Only presentation data crosses this boundary. No Controller, profile storage,
// network sockets or engine processes in the preview.
fn fixtures(count: usize) -> Vec<Endpoint> {
    let cities = [
        ("NL", "Amsterdam", "Xray", 32),
        ("PL", "Warsaw", "sing-box", 41),
        ("DE", "Frankfurt", "Xray", 47),
        ("FI", "Helsinki", "sing-box", 55),
        ("FR", "Paris", "Xray", 61),
        ("SE", "Stockholm", "sing-box", 68),
    ];
    (0..count)
        .map(|i| {
            let (country, name, engine, latency) = cities[i % cities.len()];
            Endpoint {
                id: i as i32,
                country: country.into(),
                name: format!("{name} · {:02}", i / cities.len() + 1).into(),
                engine: engine.into(),
                latency: latency + (i / cities.len()) as i32 % 100,
            }
        })
        .collect()
}

fn filtered(nodes: &[Endpoint], query: &str) -> Vec<Endpoint> {
    let q = query.trim().to_ascii_lowercase();
    nodes
        .iter()
        .filter(|n| {
            [&n.country, &n.name, &n.engine]
                .iter()
                .any(|field| field.to_ascii_lowercase().contains(&q))
        })
        .cloned()
        .collect()
}

fn main() -> Result<(), slint::PlatformError> {
    let ui = Dashboard::new()?;
    let count = if std::env::args_os().any(|a| a == "--stress") {
        1000
    } else {
        12
    };
    let nodes = fixtures(count);
    ui.set_current(nodes[0].clone());
    let model = Rc::new(VecModel::from(nodes.clone()));
    ui.set_nodes(ModelRc::from(model.clone()));
    ui.on_search(move |query: SharedString| model.set_vec(filtered(&nodes, &query)));
    ui.run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filtering_preserves_identity() {
        let nodes = fixtures(1000);
        assert_eq!(filtered(&nodes, "  ").len(), 1000);
        assert_eq!(filtered(&nodes, "wArSaW · 02")[0].id, 7);
        assert_eq!(filtered(&nodes, "sing-box").len(), 500);
        assert!(filtered(&nodes, "absent").is_empty());
    }
}
