#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(not(windows))]
compile_error!("CesCord desktop client currently targets Windows exclusively.");

#[cfg(feature = "smoke-test")]
mod smoke_test;

use cescord_client::ui::CesCordApp;
use cescord_client::ui::mascot::build_window_icon;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

fn resolve_data_root() -> PathBuf {
    if let Some(override_dir) = std::env::var_os("CESCORD_DATA_DIR")
        && !override_dir.is_empty()
    {
        return PathBuf::from(override_dir);
    }
    if let Some(local_app) = std::env::var_os("LOCALAPPDATA")
        && !local_app.is_empty()
    {
        return PathBuf::from(local_app)
            .join("CesCord")
            .join("cescord_data");
    }
    PathBuf::from("cescord_data")
}

fn main() -> ExitCode {
    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to create tokio runtime"),
    );

    let args: Vec<String> = std::env::args().collect();
    #[cfg(feature = "smoke-test")]
    if args.iter().any(|a| a == "--smoke-test-windows") {
        let report_path = args
            .iter()
            .find_map(|a| a.strip_prefix("--smoke-test-report="))
            .map(PathBuf::from);
        return smoke_test::run_windows_smoke_test(rt, report_path);
    }
    let _ = &args;

    let data_root = resolve_data_root();
    let viewport = egui::ViewportBuilder::default()
        .with_inner_size([1240.0, 780.0])
        .with_min_inner_size([900.0, 580.0])
        .with_decorations(false)
        .with_icon(build_window_icon());

    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    match eframe::run_native(
        "CesCord",
        native_options,
        Box::new(move |cc| Ok(Box::new(CesCordApp::new(cc, Arc::clone(&rt), data_root)))),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Failed to launch CesCord window: {e}");
            ExitCode::FAILURE
        }
    }
}
