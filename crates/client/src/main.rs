#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use cescord_client::ui::CesCordApp;
use cescord_client::ui::mascot::build_window_icon;
use std::path::PathBuf;
use std::sync::Arc;

fn main() -> eframe::Result {
    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Gagal membuat tokio runtime"),
    );

    let data_root = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("cescord_data")))
        .unwrap_or_else(|| PathBuf::from("cescord_data"));

    let viewport = egui::ViewportBuilder::default()
        .with_inner_size([1240.0, 780.0])
        .with_min_inner_size([900.0, 580.0])
        .with_decorations(false)
        .with_icon(build_window_icon());

    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "CesCord",
        native_options,
        Box::new(move |cc| Ok(Box::new(CesCordApp::new(cc, Arc::clone(&rt), data_root)))),
    )
}
