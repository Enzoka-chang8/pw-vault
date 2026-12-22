// release 版不跳出黑色主控台視窗
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod theme;
mod update;
mod vault;

use eframe::egui;

fn main() -> Result<(), eframe::Error> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("帳密保險箱")
        .with_inner_size([1000.0, 660.0])
        .with_min_inner_size([700.0, 460.0]);
    // 視窗左上角與工作列的圖示（exe 檔案本身的圖示由 build.rs 嵌入）
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")) {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    eframe::run_native(
        "帳密保險箱",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    )
}
