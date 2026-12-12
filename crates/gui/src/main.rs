#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod theme;
mod tray;
mod widgets;
mod win32;

use app::ByeDpiApp;
use egui::{IconData, ViewportBuilder};
use std::path::PathBuf;
use std::sync::Arc;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let autostart_minimized = args.iter().any(|a| a == "--autostart-minimized");
    let start_active = autostart_minimized || args.iter().any(|a| a == "--start");
    let dump_dir = args
        .windows(2)
        .find(|w| w[0] == "--dump-views")
        .map(|w| PathBuf::from(&w[1]));

    let (rgba, width, height) = theme::generate_icon_rgba(start_active);
    let icon = Arc::new(IconData {
        rgba,
        width,
        height,
    });

    let mut viewport = ViewportBuilder::default()
        .with_title("ByeDPI")
        .with_decorations(false)
        .with_resizable(false)
        .with_inner_size([432.0, 618.0])
        .with_icon(icon);

    if autostart_minimized {
        viewport = viewport.with_visible(false);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "ByeDPI",
        options,
        Box::new(move |cc| Ok(Box::new(ByeDpiApp::new(cc, start_active, dump_dir)))),
    )
}
