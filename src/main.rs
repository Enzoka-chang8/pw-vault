// release 版不跳出黑色主控台視窗
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod vault;

use eframe::egui;

fn main() -> Result<(), eframe::Error> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("帳密保險箱")
            .with_inner_size([980.0, 640.0])
            .with_min_inner_size([680.0, 420.0]),
        ..Default::default()
    };
    eframe::run_native(
        "帳密保險箱",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    )
}
