//! Apple HIG 風格的外觀設定：色彩、字型、圓角、間距，以及幾個共用的畫面元件。
//! 亮色／暗色各一套，跟隨 Windows 系統的深淺色設定自動切換。

use std::sync::Arc;

use eframe::egui::{
    self, text::LayoutJob, text::TextWrapping, Color32, FontFamily, FontId, Galley, Margin, Rounding,
    Sense, Shadow, Stroke, TextStyle, Theme, Vec2,
};

/// 粗體字型家族名稱（標題、清單名稱用）
const BOLD: &str = "bold";

#[derive(Clone, Copy)]
pub struct Palette {
    /// 主要背景（內容區、輸入框）
    pub bg: Color32,
    /// 次要背景（側欄、卡片）
    pub bg2: Color32,
    /// 第三層背景（一般按鈕）
    pub bg3: Color32,
    pub bg3_hover: Color32,
    pub bg3_press: Color32,
    pub text: Color32,
    pub text2: Color32,
    pub text3: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub error: Color32,
    pub warn: Color32,
    pub success: Color32,
}

fn hex(rgb: u32) -> Color32 {
    Color32::from_rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

pub fn light() -> Palette {
    Palette {
        bg: hex(0xffffff),
        bg2: hex(0xf5f5f7),
        bg3: hex(0xe8e8ed),
        bg3_hover: hex(0xdedee3),
        bg3_press: hex(0xd1d1d6),
        text: hex(0x1d1d1f),
        text2: hex(0x6e6e73),
        text3: hex(0xaeaeb2),
        accent: hex(0x0071e3),
        accent_soft: hex(0xe8f0fe),
        border: Color32::from_black_alpha(20),
        border_strong: Color32::from_black_alpha(41),
        error: hex(0xff3b30),
        // 亮色背景上 #ff9f0a 太淡看不清楚，文字用較深的橘
        warn: hex(0xc46a00),
        success: hex(0x248a3d),
    }
}

pub fn dark() -> Palette {
    Palette {
        bg: hex(0x1c1c1e),
        bg2: hex(0x2c2c2e),
        bg3: hex(0x3a3a3c),
        bg3_hover: hex(0x48484a),
        bg3_press: hex(0x545456),
        text: hex(0xf5f5f7),
        text2: hex(0x98989d),
        text3: hex(0x636366),
        accent: hex(0x0a84ff),
        accent_soft: hex(0x1a3350),
        border: Color32::from_white_alpha(26),
        border_strong: Color32::from_white_alpha(46),
        error: hex(0xff453a),
        warn: hex(0xff9f0a),
        success: hex(0x30d158),
    }
}

/// 依目前的深淺色模式取得色盤
pub fn palette(ctx: &egui::Context) -> Palette {
    if ctx.style().visuals.dark_mode {
        dark()
    } else {
        light()
    }
}

/// 啟動時呼叫一次：載入字型、設定亮色與暗色兩套樣式
pub fn install(ctx: &egui::Context) {
    setup_fonts(ctx);
    ctx.set_style_of(Theme::Light, style(&light(), false));
    ctx.set_style_of(Theme::Dark, style(&dark(), true));
}

fn style(p: &Palette, dark: bool) -> egui::Style {
    let mut s = egui::Style::default();

    s.text_styles = [
        (TextStyle::Heading, FontId::new(24.0, FontFamily::Name(BOLD.into()))),
        (TextStyle::Body, FontId::new(15.0, FontFamily::Proportional)),
        (TextStyle::Button, FontId::new(14.5, FontFamily::Proportional)),
        (TextStyle::Small, FontId::new(12.0, FontFamily::Proportional)),
        (TextStyle::Monospace, FontId::new(14.5, FontFamily::Monospace)),
    ]
    .into();

    let sp = &mut s.spacing;
    sp.item_spacing = Vec2::new(8.0, 8.0);
    sp.button_padding = Vec2::new(14.0, 6.0);
    sp.interact_size.y = 30.0;
    sp.menu_margin = Margin::same(6.0);
    sp.window_margin = Margin::same(20.0);
    sp.scroll.bar_width = 6.0;
    sp.scroll.floating = true;

    let mut v = if dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    v.panel_fill = p.bg;
    v.window_fill = p.bg;
    v.window_stroke = Stroke::new(1.0_f32, p.border);
    v.window_rounding = Rounding::same(14.0);
    v.menu_rounding = Rounding::same(10.0);
    v.window_shadow = Shadow {
        offset: Vec2::new(0.0, 8.0),
        blur: 28.0,
        spread: 0.0,
        color: Color32::from_black_alpha(if dark { 110 } else { 34 }),
    };
    v.popup_shadow = Shadow {
        offset: Vec2::new(0.0, 4.0),
        blur: 14.0,
        spread: 0.0,
        color: Color32::from_black_alpha(if dark { 90 } else { 26 }),
    };
    v.extreme_bg_color = p.bg2; // 輸入框底色
    v.faint_bg_color = p.bg2;
    v.code_bg_color = p.bg3;
    v.hyperlink_color = p.accent;
    v.warn_fg_color = p.warn;
    v.error_fg_color = p.error;
    v.selection.bg_fill = if dark { Color32::from_rgb(0x1f, 0x4e, 0x86) } else { hex(0xb3d4fc) };
    v.selection.stroke = Stroke::new(1.5_f32, p.accent); // 輸入框取得焦點時的外框
    v.striped = false;
    v.indent_has_left_vline = false;
    v.interact_cursor = Some(egui::CursorIcon::PointingHand);

    let w = &mut v.widgets;
    w.noninteractive.bg_fill = p.bg;
    w.noninteractive.weak_bg_fill = p.bg;
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border); // 分隔線
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.noninteractive.rounding = Rounding::same(10.0);

    w.inactive.bg_fill = p.bg3;
    w.inactive.weak_bg_fill = p.bg3;
    w.inactive.bg_stroke = Stroke::NONE;
    w.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.inactive.rounding = Rounding::same(8.0);

    w.hovered.bg_fill = p.bg3_hover;
    w.hovered.weak_bg_fill = p.bg3_hover;
    w.hovered.bg_stroke = Stroke::new(1.0_f32, p.border_strong);
    w.hovered.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.hovered.rounding = Rounding::same(8.0);
    w.hovered.expansion = 0.0;

    w.active.bg_fill = p.bg3_press;
    w.active.weak_bg_fill = p.bg3_press;
    w.active.bg_stroke = Stroke::new(1.0_f32, p.border_strong);
    w.active.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.active.rounding = Rounding::same(8.0);
    w.active.expansion = 0.0;

    w.open = w.hovered;
    s.visuals = v;
    s
}

/// 字型：英數用 Segoe UI、中文用微軟正黑體、等寬用 Consolas；另建一組粗體給標題。
/// 找不到的字型就略過，退回 egui 內建字型。
fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let mut load = |name: &str, paths: &[&str]| -> bool {
        for path in paths {
            if let Ok(bytes) = std::fs::read(path) {
                fonts.font_data.insert(name.to_owned(), egui::FontData::from_owned(bytes));
                return true;
            }
        }
        false
    };
    let ui_font = load("ui", &[r"C:\Windows\Fonts\segoeui.ttf"]);
    let ui_bold = load("ui-bold", &[r"C:\Windows\Fonts\segoeuib.ttf", r"C:\Windows\Fonts\seguisb.ttf"]);
    let mono = load("mono", &[r"C:\Windows\Fonts\consola.ttf"]);
    let cjk = load(
        "cjk",
        &[r"C:\Windows\Fonts\msjh.ttc", r"C:\Windows\Fonts\msjh.ttf", r"C:\Windows\Fonts\msyh.ttc", r"C:\Windows\Fonts\mingliu.ttc"],
    );
    let cjk_bold = load("cjk-bold", &[r"C:\Windows\Fonts\msjhbd.ttc", r"C:\Windows\Fonts\msjhbd.ttf", r"C:\Windows\Fonts\msyhbd.ttc"]);

    let base_prop = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let base_mono = fonts.families.get(&FontFamily::Monospace).cloned().unwrap_or_default();

    // 中文字型要排在 egui 內建的 emoji 字型前面，否則全形標點（？、！）會被 emoji 字型搶去畫
    let mut prop = Vec::new();
    if ui_font {
        prop.push("ui".to_owned());
    }
    if cjk {
        prop.push("cjk".to_owned());
    }
    prop.extend(base_prop.iter().cloned());

    let mut monos = Vec::new();
    if mono {
        monos.push("mono".to_owned());
    }
    if cjk {
        monos.push("cjk".to_owned());
    }
    monos.extend(base_mono);

    let mut bold = Vec::new();
    if ui_bold {
        bold.push("ui-bold".to_owned());
    }
    if cjk_bold {
        bold.push("cjk-bold".to_owned());
    }
    bold.extend(prop.iter().cloned()); // 沒有粗體字型時退回一般字型

    fonts.families.insert(FontFamily::Proportional, prop);
    fonts.families.insert(FontFamily::Monospace, monos);
    fonts.families.insert(FontFamily::Name(BOLD.into()), bold);
    ctx.set_fonts(fonts);
}

// ───────────────────────── 共用元件 ─────────────────────────

pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(BOLD.into()))
}

/// 主要按鈕：藍底白字
pub fn primary_button(text: &str, p: &Palette) -> egui::Button<'static> {
    egui::Button::new(egui::RichText::new(text.to_owned()).color(Color32::WHITE))
        .fill(p.accent)
        .stroke(Stroke::NONE)
}

/// 危險操作按鈕：紅底白字
pub fn danger_button(text: &str, p: &Palette) -> egui::Button<'static> {
    egui::Button::new(egui::RichText::new(text.to_owned()).color(Color32::WHITE))
        .fill(p.error)
        .stroke(Stroke::NONE)
}

/// 欄位旁的小按鈕
pub fn small_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(egui::RichText::new(text.to_owned()).size(13.0)).min_size(Vec2::new(0.0, 26.0))
}

/// 分組卡片（像 iOS 設定的分組清單）
pub fn card(p: &Palette) -> egui::Frame {
    egui::Frame::none().fill(p.bg2).rounding(Rounding::same(12.0)).inner_margin(Margin::symmetric(14.0, 6.0))
}

/// 浮起的卡片（解鎖畫面用）
pub fn elevated_card(p: &Palette, dark: bool) -> egui::Frame {
    egui::Frame::none()
        .fill(p.bg)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(Rounding::same(18.0))
        .inner_margin(Margin::symmetric(32.0, 28.0))
        .shadow(Shadow {
            offset: Vec2::new(0.0, 6.0),
            blur: 24.0,
            spread: 0.0,
            color: Color32::from_black_alpha(if dark { 90 } else { 20 }),
        })
}

/// 把固定寬度的區塊水平置中（egui 的 Frame 在 vertical_centered 裡不會自動置中）
pub fn centered<R>(ui: &mut egui::Ui, width: f32, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let pad = ((ui.available_width() - width) / 2.0).max(0.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.add_space(pad);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            add(ui)
        })
        .inner
    })
    .inner
}

/// 卡片內各列之間的細分隔線
pub fn hairline(ui: &mut egui::Ui) {
    ui.add(egui::Separator::default().spacing(2.0));
}

/// 小節標題（灰色小字）
pub fn section_label(ui: &mut egui::Ui, text: &str, p: &Palette) {
    ui.add_space(4.0);
    ui.label(egui::RichText::new(text).size(12.5).color(p.text2));
}

/// 對話框標題列：小標題 + 右側關閉鈕。回傳是否按了關閉。
pub fn dialog_header(ui: &mut egui::Ui, title: &str, p: &Palette) -> bool {
    let mut close = false;
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(title).font(bold(16.0)).color(p.text));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let x = egui::Button::new(egui::RichText::new("×").size(20.0).color(p.text2)).frame(false);
            close = ui.add(x).on_hover_text("關閉").clicked();
        });
    });
    close
}

/// 可移除的標籤膠囊（編輯表單用），點一下移除
pub fn removable_chip(ui: &mut egui::Ui, text: &str, p: &Palette) -> egui::Response {
    ui.scope(|ui| {
        ui.spacing_mut().button_padding = Vec2::new(10.0, 3.0);
        ui.spacing_mut().interact_size.y = 0.0;
        ui.add(
            egui::Button::new(egui::RichText::new(format!("{text}  ×")).size(13.0).color(p.accent))
                .fill(p.accent_soft)
                .rounding(Rounding::same(99.0)),
        )
        .on_hover_text("點一下移除")
    })
    .inner
}

/// 標籤膠囊
pub fn tag_chip(ui: &mut egui::Ui, text: &str, p: &Palette) {
    egui::Frame::none()
        .fill(p.accent_soft)
        .rounding(Rounding::same(99.0))
        .inner_margin(Margin::symmetric(8.0, 2.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(format!("#{text}")).size(12.0).color(p.accent));
        });
}

const AVATAR_COLORS: [u32; 8] = [0x0a84ff, 0x30b158, 0x5e5ce6, 0xff9f0a, 0xff375f, 0xaf52de, 0x32ade6, 0xff6b3d];

fn avatar_color(name: &str) -> Color32 {
    let h = name.chars().fold(0u32, |acc, c| acc.wrapping_mul(31).wrapping_add(c as u32));
    hex(AVATAR_COLORS[(h as usize) % AVATAR_COLORS.len()])
}

fn initial(name: &str) -> String {
    name.trim().chars().next().map(|c| c.to_uppercase().collect()).unwrap_or_else(|| "?".into())
}

/// 圓形字首頭像（依名稱固定配色）
pub fn paint_avatar(painter: &egui::Painter, center: egui::Pos2, radius: f32, name: &str, fill: Option<Color32>) {
    painter.circle_filled(center, radius, fill.unwrap_or_else(|| avatar_color(name)));
    // 不能用 Align2::CENTER_CENTER：那是以整行文字框置中，字型上下留白不對稱，字母會偏右下。
    // 改用字形實際筆畫的範圍（mesh_bounds）對齊圓心。
    let galley = painter.layout_no_wrap(initial(name), bold(radius * 0.95), Color32::WHITE);
    let offset = galley.mesh_bounds.center().to_vec2();
    painter.galley(center - offset, galley, Color32::WHITE);
}

pub fn avatar(ui: &mut egui::Ui, name: &str, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    if ui.is_rect_visible(rect) {
        paint_avatar(ui.painter(), rect.center(), size / 2.0, name, None);
    }
}

/// 單行文字，超過寬度就以「…」截斷
pub fn one_line(ui: &egui::Ui, text: &str, font: FontId, color: Color32, width: f32) -> Arc<Galley> {
    let mut job = LayoutJob::simple_singleline(text.to_owned(), font, color);
    job.wrap = TextWrapping::truncate_at_width(width.max(10.0));
    ui.fonts(|f| f.layout_job(job))
}

/// 側欄清單的一列：頭像 + 名稱 + 帳號，選取時藍底白字
pub fn list_row(ui: &mut egui::Ui, selected: bool, title: &str, subtitle: &str, p: &Palette) -> egui::Response {
    let height = if subtitle.is_empty() { 44.0 } else { 52.0 };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::click());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter_at(rect);
        let fill = if selected {
            p.accent
        } else if resp.hovered() {
            p.bg3
        } else {
            Color32::TRANSPARENT
        };
        painter.rect_filled(rect, Rounding::same(10.0), fill);

        let r = 16.0;
        let c = egui::pos2(rect.left() + 10.0 + r, rect.center().y);
        let ring = if selected { Some(Color32::from_white_alpha(60)) } else { None };
        paint_avatar(&painter, c, r, title, ring);

        let tx = c.x + r + 10.0;
        let tw = rect.right() - tx - 8.0;
        let (c1, c2) = if selected { (Color32::WHITE, Color32::from_white_alpha(200)) } else { (p.text, p.text2) };
        let g1 = one_line(ui, title, FontId::proportional(14.5), c1, tw);
        if subtitle.is_empty() {
            painter.galley(egui::pos2(tx, rect.center().y - g1.size().y / 2.0), g1, c1);
        } else {
            let g2 = one_line(ui, subtitle, FontId::proportional(12.5), c2, tw);
            let total = g1.size().y + 1.0 + g2.size().y;
            let y = rect.center().y - total / 2.0;
            let h1 = g1.size().y;
            painter.galley(egui::pos2(tx, y), g1, c1);
            painter.galley(egui::pos2(tx, y + h1 + 1.0), g2, c2);
        }
    }
    resp
}
