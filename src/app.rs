use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Align2, Frame, Key, Layout, Margin, Modifiers, RichText, TextEdit, Vec2};
use zeroize::Zeroize;

use crate::theme;
use crate::vault::{self, Entry, Session};

const AUTO_LOCK: Duration = Duration::from_secs(5 * 60);
const CLIPBOARD_CLEAR: Duration = Duration::from_secs(30);
const STATUS_TTL: Duration = Duration::from_secs(6);
const MIN_MASTER_LEN: usize = 8;

#[derive(Clone, Copy)]
enum Field {
    Url,
    Username,
    Password,
}

enum Action {
    Select(u64),
    Copy(u64, Field),
    New,
    Edit(u64),
    Delete(u64),
    SaveDraft,
    CancelDraft,
    Lock,
    Import,
    AskExport,
    DoExport,
    OpenSecurity,
    SubmitSecurity,
}

/// 「安全設定」對話框：修改主密碼及／或找回問題。
#[derive(Default)]
struct SecurityForm {
    current: String,
    new1: String,
    new2: String,
    question: String,
    answer: String,
    ascii_warn: bool,
    error: Option<String>,
}

impl Drop for SecurityForm {
    fn drop(&mut self) {
        self.current.zeroize();
        self.new1.zeroize();
        self.new2.zeroize();
        self.answer.zeroize();
    }
}

/// 「忘記主密碼」畫面的狀態。
struct RecoverState {
    probe: Result<Option<(vault::Recovery, vault::KdfParams)>, String>,
    answer: String,
    result: Option<Result<(String, String), String>>,
    fails: u32,
    blocked_until: Option<Instant>,
}

impl RecoverState {
    fn blocked_secs(&self) -> Option<u64> {
        self.blocked_until
            .and_then(|t| t.checked_duration_since(Instant::now()))
            .map(|d| d.as_secs() + 1)
    }

    fn check(&mut self) {
        if self.blocked_secs().is_some() {
            return;
        }
        let Ok(Some((rec, params))) = &self.probe else { return };
        match rec.reveal(&self.answer, *params) {
            Ok(hint) => {
                self.fails = 0;
                self.result = Some(Ok(hint));
            }
            Err(e) => {
                self.fails += 1;
                // 連錯 3 次後開始鎖定：30 秒、60 秒、120 秒…最多 10 分鐘
                if self.fails >= 3 {
                    let secs = (30u64 << (self.fails - 3).min(5)).min(600);
                    self.blocked_until = Some(Instant::now() + Duration::from_secs(secs));
                }
                self.result = Some(Err(e));
            }
        }
        self.answer.zeroize();
    }
}

impl Drop for RecoverState {
    fn drop(&mut self) {
        self.answer.zeroize();
        if let Some(Ok((h, t))) = self.result.as_mut() {
            h.zeroize();
            t.zeroize();
        }
    }
}

struct Status {
    text: String,
    at: Instant,
    error: bool,
}

pub struct App {
    vault_path: PathBuf,
    session: Option<Session>,
    pw1: String,
    pw2: String,
    q_input: String,
    a_input: String,
    ascii_warn: bool,
    recover: Option<RecoverState>,
    login_error: Option<String>,
    status: Option<Status>,
    search: String,
    selected: Option<u64>,
    draft: Option<Entry>,
    show_pw: bool,
    confirm_delete: bool,
    confirm_export: bool,
    security: Option<SecurityForm>,
    last_activity: Instant,
    focus_search: bool,
    scroll_to_selected: bool,
    copied_secret: Option<String>,
    /// 程式 icon，顯示在解鎖畫面與空狀態
    logo: egui::TextureHandle,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::install(&cc.egui_ctx);
        let logo = {
            let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")).expect("內建 icon 損毀");
            let img = egui::ColorImage::from_rgba_unmultiplied([icon.width as usize, icon.height as usize], &icon.rgba);
            cc.egui_ctx.load_texture("logo", img, egui::TextureOptions::LINEAR)
        };
        #[allow(unused_mut)]
        let mut app = Self {
            logo,
            vault_path: default_vault_path(),
            session: None,
            pw1: String::new(),
            pw2: String::new(),
            q_input: String::new(),
            a_input: String::new(),
            ascii_warn: false,
            recover: None,
            login_error: None,
            status: None,
            search: String::new(),
            selected: None,
            draft: None,
            show_pw: false,
            confirm_delete: false,
            confirm_export: false,
            security: None,
            last_activity: Instant::now(),
            focus_search: false,
            scroll_to_selected: false,
            copied_secret: None,
        };
        // 開發用：debug 版可用環境變數自動解鎖，方便截圖測試介面。
        // release 版（發佈給使用者的 exe）會在編譯時完全移除這段程式碼。
        #[cfg(debug_assertions)]
        {
            if let Ok(pw) = std::env::var("PWV_DEV_UNLOCK") {
                if let Ok(s) = Session::open(app.vault_path.clone(), &pw) {
                    let first = s.data.entries.first().map(|e| e.id);
                    app.session = Some(s);
                    // PWV_DEV_SCREEN=edit：直接開啟第一筆的編輯畫面
                    if let (Ok("edit"), Some(id)) = (std::env::var("PWV_DEV_SCREEN").as_deref(), first) {
                        app.handle(Action::Edit(id));
                    }
                }
            }
            // PWV_DEV_THEME=dark / light：強制深淺色，方便截圖檢查兩套配色
            match std::env::var("PWV_DEV_THEME").as_deref() {
                Ok("dark") => cc.egui_ctx.set_theme(egui::Theme::Dark),
                Ok("light") => cc.egui_ctx.set_theme(egui::Theme::Light),
                _ => {}
            }
        }
        app
    }

    // ───────────────────────── 解鎖 / 建立 ─────────────────────────

    fn ui_login(&mut self, ctx: &egui::Context) {
        let creating = !self.vault_path.exists();
        if self.recover.is_some() && !creating {
            self.ui_recover(ctx);
            return;
        }
        let mut submit = false;
        let mut open_recover = false;
        let p = theme::palette(ctx);
        let dark = ctx.style().visuals.dark_mode;
        let logo = self.logo.clone();
        const FW: f32 = 300.0; // 欄位寬度
        egui::CentralPanel::default().frame(Frame::none().fill(p.bg2)).show(ctx, |ui| {
          egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.vertical_centered(|ui| {
              ui.add_space(if creating { 28.0 } else { (ui.available_height() * 0.12).max(28.0) });
              theme::centered(ui, FW + 66.0, |ui| theme::elevated_card(&p, dark).show(ui, |ui| {
                ui.set_width(FW);
                ui.vertical_centered(|ui| {
                ui.add(egui::Image::new((logo.id(), Vec2::splat(72.0))));
                ui.add_space(6.0);
                ui.label(RichText::new("帳密保險箱").font(theme::bold(24.0)).color(p.text));
                ui.add_space(2.0);
                if creating {
                    ui.label(RichText::new("第一次使用，請設定主密碼（至少 8 個字元）").color(p.text2));
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("找回功能只會提示前兩碼與後兩碼，無法還原完整主密碼，請抄在紙上另外保存。")
                            .size(12.5)
                            .color(p.warn),
                    );
                } else {
                    ui.label(RichText::new("輸入主密碼以解鎖").color(p.text2));
                }
                ui.add_space(16.0);

                // 先把 Enter 攔下來自己處理：不等輸入框「失去焦點」才判斷，輸入法狀態怎樣都能觸發。
                // 解鎖時 Enter 直接解鎖；建立保險箱時 Enter 跳到下一欄，最後一欄才送出。
                let enter = ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter));
                let mut focus_next: u8 = 0;
                let mut any_focused = false;
                let (r1, s1) = password_field(ui, &mut self.pw1, "主密碼", FW);
                if ui.memory(|m| m.focused().is_none()) {
                    r1.request_focus();
                }
                any_focused |= r1.has_focus();
                if r1.has_focus() && enter {
                    if creating {
                        focus_next = 2;
                    } else {
                        submit = true;
                    }
                }
                let mut stripped = s1;
                if creating {
                    let (r2, s2) = password_field(ui, &mut self.pw2, "再輸入一次主密碼", FW);
                    stripped |= s2;
                    if focus_next == 2 {
                        r2.request_focus();
                    }
                    any_focused |= r2.has_focus();
                    if r2.has_focus() && enter {
                        focus_next = 3;
                    }

                    ui.add_space(14.0);
                    ui.label(
                        RichText::new("找回問題：忘記主密碼時，答對可看到主密碼的前兩碼與後兩碼")
                            .size(12.5)
                            .color(p.text2),
                    );
                    let r3 = ui.add(
                        TextEdit::singleline(&mut self.q_input)
                            .hint_text("問題，例如：我第一台機車的車牌？")
                            .margin(Vec2::new(10.0, 7.0))
                            .desired_width(FW),
                    );
                    if focus_next == 3 {
                        r3.request_focus();
                    }
                    any_focused |= r3.has_focus();
                    if r3.has_focus() && enter {
                        focus_next = 4;
                    }
                    let r4 = ui.add(
                        TextEdit::singleline(&mut self.a_input)
                            .hint_text("答案（不分大小寫）")
                            .margin(Vec2::new(10.0, 7.0))
                            .desired_width(FW),
                    );
                    if focus_next == 4 {
                        r4.request_focus();
                    }
                    any_focused |= r4.has_focus();
                    if r4.has_focus() && enter {
                        submit = true;
                    }
                }
                if enter && (!creating || !any_focused) {
                    submit = true;
                }
                if stripped {
                    self.ascii_warn = true;
                }
                if self.ascii_warn {
                    ui.label(RichText::new("主密碼只能用英文、數字與符號，中文字元已自動移除").size(12.5).color(p.warn));
                }

                ui.add_space(10.0);
                let label = if creating { "建立保險箱" } else { "解鎖" };
                if ui.add(theme::primary_button(label, &p).min_size(Vec2::new(FW, 36.0))).clicked() {
                    submit = true;
                }
                if let Some(err) = &self.login_error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(err).size(13.0).color(p.error));
                }
                if !creating {
                    ui.add_space(4.0);
                    let forgot = egui::Button::new(RichText::new("忘記主密碼？").size(13.0).color(p.accent)).frame(false);
                    if ui.add(forgot).clicked() {
                        open_recover = true;
                    }
                }
                });
              }));
              ui.add_space(16.0);
              ui.label(
                  RichText::new(format!("檔案位置：{}", self.vault_path.display()))
                      .size(11.5)
                      .color(p.text3),
              );
              ui.add_space(16.0);
            });
          });
        });
        if open_recover {
            self.pw1.zeroize();
            self.login_error = None;
            self.recover = Some(RecoverState {
                probe: vault::load_recovery(&self.vault_path),
                answer: String::new(),
                result: None,
                fails: 0,
                blocked_until: None,
            });
        } else if submit {
            self.try_login(creating);
        }
    }

    fn ui_recover(&mut self, ctx: &egui::Context) {
        let Some(st) = self.recover.as_mut() else { return };
        let mut back = false;
        let mut submit = false;
        let p = theme::palette(ctx);
        let dark = ctx.style().visuals.dark_mode;
        const FW: f32 = 300.0;
        egui::CentralPanel::default().frame(Frame::none().fill(p.bg2)).show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() * 0.12).max(28.0));
                theme::centered(ui, FW + 66.0, |ui| {
                    theme::elevated_card(&p, dark).show(ui, |ui| {
                        ui.set_width(FW);
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("忘記主密碼").font(theme::bold(22.0)).color(p.text));
                            ui.add_space(10.0);
                            match &st.probe {
                                Err(e) => {
                                    ui.label(RichText::new(e).color(p.error));
                                }
                                Ok(None) => {
                                    ui.label("這個保險箱沒有設定找回問題，無法提供提示。");
                                    ui.label(RichText::new("解鎖後可到「更多 → 安全設定」補設定。").color(p.text2));
                                }
                                Ok(Some((rec, _))) => {
                                    ui.label(RichText::new("請回答你設定的找回問題").color(p.text2));
                                    ui.add_space(4.0);
                                    ui.label(RichText::new(&rec.question).font(theme::bold(17.0)).color(p.text));
                                    ui.add_space(12.0);
                                    let blocked = st.blocked_secs();
                                    let r = ui.add_enabled(
                                        blocked.is_none(),
                                        TextEdit::singleline(&mut st.answer)
                                            .hint_text("答案（不分大小寫）")
                                            .margin(Vec2::new(10.0, 7.0))
                                            .desired_width(FW),
                                    );
                                    if blocked.is_none() && ui.memory(|m| m.focused().is_none()) {
                                        r.request_focus();
                                    }
                                    if blocked.is_none() && ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Enter)) {
                                        submit = true;
                                    }
                                    ui.add_space(6.0);
                                    let btn = theme::primary_button("確認答案", &p).min_size(Vec2::new(FW, 36.0));
                                    if ui.add_enabled(blocked.is_none(), btn).clicked() {
                                        submit = true;
                                    }
                                    if let Some(secs) = blocked {
                                        ui.label(RichText::new(format!("答錯太多次，請 {secs} 秒後再試")).color(p.warn));
                                    }
                                    match &st.result {
                                        Some(Ok((head, tail))) => {
                                            ui.add_space(12.0);
                                            theme::card(&p).show(ui, |ui| {
                                                ui.set_width(FW - 28.0);
                                                ui.vertical_centered(|ui| {
                                                    ui.add_space(6.0);
                                                    ui.label(RichText::new("答對了！你的主密碼").color(p.success));
                                                    ui.label(
                                                        RichText::new(format!("{head} ･･････ {tail}"))
                                                            .size(24.0)
                                                            .monospace()
                                                            .color(p.text),
                                                    );
                                                    ui.label(RichText::new("只提供前兩碼與後兩碼").size(12.0).color(p.text2));
                                                    ui.add_space(6.0);
                                                });
                                            });
                                        }
                                        Some(Err(e)) => {
                                            ui.add_space(4.0);
                                            ui.label(RichText::new(e).size(13.0).color(p.error));
                                        }
                                        None => {}
                                    }
                                }
                            }
                            ui.add_space(10.0);
                            let back_btn = egui::Button::new(RichText::new("‹ 返回解鎖").size(13.0).color(p.accent)).frame(false);
                            if ui.add(back_btn).clicked() {
                                back = true;
                            }
                        });
                    });
                });
            });
        });
        if submit {
            st.check();
            ctx.request_repaint();
        }
        if back {
            self.recover = None;
        }
    }

    fn try_login(&mut self, creating: bool) {
        let result = if creating {
            if self.pw1.chars().count() < MIN_MASTER_LEN {
                Err(format!("主密碼至少需要 {MIN_MASTER_LEN} 個字元"))
            } else if self.pw1 != self.pw2 {
                Err("兩次輸入的主密碼不一致".to_string())
            } else if self.q_input.trim().is_empty() || vault::normalize_answer(&self.a_input).is_empty() {
                Err("請填寫找回問題與答案".to_string())
            } else if vault::normalize_answer(&self.a_input) == self.pw1.to_lowercase() {
                Err("找回答案不可以和主密碼相同".to_string())
            } else {
                Session::create(self.vault_path.clone(), &self.pw1, Some((&self.q_input, &self.a_input)))
            }
        } else {
            Session::open(self.vault_path.clone(), &self.pw1)
        };
        self.pw1.zeroize();
        self.pw2.zeroize();
        self.ascii_warn = false;
        match result {
            Ok(s) => {
                let has_recovery = s.recovery_question().is_some();
                self.session = Some(s);
                self.q_input.zeroize();
                self.a_input.zeroize();
                self.login_error = None;
                self.focus_search = true;
                self.last_activity = Instant::now();
                if creating {
                    self.set_status("保險箱已建立", false);
                } else if !has_recovery {
                    self.set_status("尚未設定找回問題，建議到「更多 → 安全設定」設定", true);
                }
            }
            Err(e) => self.login_error = Some(e),
        }
    }

    // ───────────────────────── 主畫面 ─────────────────────────

    fn ui_main(&mut self, ctx: &egui::Context) {
        let mut action: Option<Action> = None;
        let editing = self.draft.is_some();

        let (k_find, k_new, k_lock, k_save) = ctx.input_mut(|i| {
            (
                i.consume_key(Modifiers::COMMAND, Key::F),
                i.consume_key(Modifiers::COMMAND, Key::N),
                i.consume_key(Modifiers::COMMAND, Key::L),
                i.consume_key(Modifiers::COMMAND, Key::S),
            )
        });
        if k_find {
            self.focus_search = true;
        }
        if k_new && !editing {
            action = Some(Action::New);
        }
        if k_save && editing {
            action = Some(Action::SaveDraft);
        }
        if k_lock {
            action = Some(Action::Lock);
        }

        let ids = self.filtered_ids();
        if !editing {
            let still_visible = self.selected.is_some_and(|id| ids.contains(&id));
            if !still_visible {
                let first = ids.first().copied();
                if first != self.selected {
                    self.selected = first;
                    self.show_pw = false;
                    self.confirm_delete = false;
                }
            }
        }
        let total = self.session.as_ref().map_or(0, |s| s.data.entries.len());
        let p = theme::palette(ctx);

        // 上方工具列：搜尋框 + 按鈕
        let bar = Frame::none().fill(p.bg).inner_margin(Margin::symmetric(16.0, 10.0));
        egui::TopBottomPanel::top("toolbar").frame(bar).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("🔒 鎖定").on_hover_text("Ctrl+L").clicked() {
                        action = Some(Action::Lock);
                    }
                    ui.menu_button("⚙ 更多", |ui| {
                        ui.set_min_width(220.0);
                        if ui.button("從 CSV 匯入…").clicked() {
                            action = Some(Action::Import);
                            ui.close_menu();
                        }
                        if ui.button("匯出成 CSV（未加密）…").clicked() {
                            action = Some(Action::AskExport);
                            ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("安全設定（主密碼／找回問題）…").clicked() {
                            action = Some(Action::OpenSecurity);
                            ui.close_menu();
                        }
                    });
                    if ui
                        .add_enabled(!editing, theme::primary_button("＋ 新增", &p))
                        .on_hover_text("Ctrl+N")
                        .clicked()
                    {
                        action = Some(Action::New);
                    }
                    ui.add_space(4.0);

                    let resp = ui.add_sized(
                        [ui.available_width(), 34.0],
                        TextEdit::singleline(&mut self.search)
                            .margin(Vec2::new(12.0, 8.0))
                            .hint_text("🔍  搜尋名稱、帳號、網址、標籤或備註（Ctrl+F，多個關鍵字用空白分隔）"),
                    );
                    if self.focus_search {
                        resp.request_focus();
                        self.focus_search = false;
                    }
                    if resp.has_focus() && !ids.is_empty() && !editing {
                        let (down, up) =
                            ui.input(|i| (i.key_pressed(Key::ArrowDown), i.key_pressed(Key::ArrowUp)));
                        if down || up {
                            let idx = self
                                .selected
                                .and_then(|s| ids.iter().position(|&x| x == s))
                                .unwrap_or(0);
                            let next = if down { (idx + 1).min(ids.len() - 1) } else { idx.saturating_sub(1) };
                            action = Some(Action::Select(ids[next]));
                            self.scroll_to_selected = true;
                        }
                    }
                    if resp.lost_focus() {
                        let (enter, esc) =
                            ui.input(|i| (i.key_pressed(Key::Enter), i.key_pressed(Key::Escape)));
                        if enter {
                            if let (Some(id), false) = (self.selected, editing) {
                                action = Some(Action::Copy(id, Field::Password));
                            }
                            self.focus_search = true;
                        }
                        if esc {
                            self.search.clear();
                            self.focus_search = true;
                        }
                    }
                });
            });
        });

        // 下方狀態列
        let status_bar = Frame::none().fill(p.bg2).inner_margin(Margin::symmetric(16.0, 5.0));
        egui::TopBottomPanel::bottom("status").frame(status_bar).show(ctx, |ui| {
            ui.horizontal(|ui| {
                if let Some(st) = &self.status {
                    if st.at.elapsed() < STATUS_TTL {
                        let color = if st.error { p.error } else { p.success };
                        ui.label(RichText::new("●").size(10.0).color(color));
                        ui.label(RichText::new(&st.text).size(13.0).color(p.text));
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new("Enter 複製密碼 · ↑↓ 切換 · Esc 清除搜尋 · 雙擊複製密碼 · 閒置 5 分鐘自動鎖定")
                            .size(11.5)
                            .color(p.text3),
                    );
                });
            });
        });

        // 左側清單
        let side = Frame::none().fill(p.bg2).inner_margin(Margin { left: 10.0, right: 10.0, top: 12.0, bottom: 8.0 });
        egui::SidePanel::left("list")
            .frame(side)
            .resizable(true)
            .default_width(290.0)
            .width_range(210.0..=520.0)
            .show(ctx, |ui| {
                let summary = if self.search.trim().is_empty() {
                    format!("全部項目 · {total}")
                } else {
                    format!("搜尋結果 · {} / {total}", ids.len())
                };
                ui.horizontal(|ui| {
                    ui.add_space(6.0);
                    ui.label(RichText::new(summary).size(12.5).color(p.text2));
                });
                ui.add_space(2.0);
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                    let Some(session) = self.session.as_ref() else { return };
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.add_enabled_ui(!editing, |ui| {
                        for &id in &ids {
                            let Some(e) = session.find(id) else { continue };
                            let is_sel = self.selected == Some(id);
                            let title = if e.title.is_empty() { "(未命名)" } else { e.title.as_str() };
                            let resp = theme::list_row(ui, is_sel, title, &e.username, &p);
                            if is_sel && self.scroll_to_selected {
                                resp.scroll_to_me(Some(Align::Center));
                                self.scroll_to_selected = false;
                            }
                            if resp.double_clicked() {
                                action = Some(Action::Copy(id, Field::Password));
                            } else if resp.clicked() {
                                action = Some(Action::Select(id));
                            }
                        }
                    });
                });
            });

        // 右側內容：編輯表單 / 詳細資料 / 空狀態
        let content = Frame::none().fill(p.bg).inner_margin(Margin { left: 28.0, right: 28.0, top: 22.0, bottom: 12.0 });
        egui::CentralPanel::default().frame(content).show(ctx, |ui| {
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                if let Some(d) = self.draft.as_mut() {
                    edit_form(ui, d, &mut self.show_pw, &mut action);
                } else if let Some(e) = self.selected.and_then(|id| self.session.as_ref().and_then(|s| s.find(id))) {
                    detail_view(ui, e, &mut self.show_pw, &mut self.confirm_delete, &mut action);
                } else {
                    empty_view(ui, total, &self.logo, &mut action);
                }
            });
        });

        // 對話框：安全設定（主密碼／找回問題）
        if let Some(form) = self.security.as_mut() {
            let mut open = true;
            egui::Window::new("安全設定")
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .open(&mut open)
                .show(ctx, |ui| {
                    let mut stripped = false;
                    egui::Grid::new("security_grid").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                        ui.label("目前主密碼 *");
                        stripped |= password_field(ui, &mut form.current, "", 240.0).1;
                        ui.end_row();
                        ui.label("新主密碼");
                        stripped |= password_field(ui, &mut form.new1, "留空表示不變更", 240.0).1;
                        ui.end_row();
                        ui.label("再輸入一次");
                        stripped |= password_field(ui, &mut form.new2, "", 240.0).1;
                        ui.end_row();
                        ui.label("找回問題 *");
                        ui.add(TextEdit::singleline(&mut form.question).desired_width(240.0));
                        ui.end_row();
                        ui.label("答案 *");
                        ui.add(
                            TextEdit::singleline(&mut form.answer)
                                .hint_text("每次儲存都需重新輸入")
                                .desired_width(240.0),
                        );
                        ui.end_row();
                    });
                    if stripped {
                        form.ascii_warn = true;
                    }
                    if form.ascii_warn {
                        ui.label(RichText::new("主密碼只能用英文、數字與符號").size(13.0).color(p.warn));
                    }
                    if let Some(err) = &form.error {
                        ui.label(RichText::new(err).size(13.0).color(p.error));
                    }
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("注意：backups 資料夾裡的舊備份仍是舊主密碼與舊找回問題。").size(12.0).color(p.text2),
                    );
                    ui.add_space(8.0);
                    if ui.add(theme::primary_button("儲存設定", &p).min_size(Vec2::new(120.0, 32.0))).clicked() {
                        action = Some(Action::SubmitSecurity);
                    }
                });
            if !open {
                self.security = None;
            }
        }

        // 對話框：匯出警告
        if self.confirm_export {
            let mut open = true;
            let mut cancel = false;
            egui::Window::new("匯出未加密的 CSV")
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .open(&mut open)
                .show(ctx, |ui| {
                    ui.set_max_width(420.0);
                    ui.label(RichText::new("⚠ 匯出的 CSV 沒有加密，任何人拿到都能看到所有密碼。").color(p.warn));
                    ui.label(RichText::new("建議只在緊急備份或搬家時使用，用完立刻刪除或存到安全的地方。").color(p.text2));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.add(theme::danger_button("我了解，選擇存檔位置…", &p)).clicked() {
                            action = Some(Action::DoExport);
                        }
                        if ui.button("取消").clicked() {
                            cancel = true;
                        }
                    });
                });
            if !open || cancel {
                self.confirm_export = false;
            }
        }

        if let Some(a) = action {
            self.handle(a);
            ctx.request_repaint();
        }
    }

    fn handle(&mut self, action: Action) {
        match action {
            Action::Select(id) => {
                if self.selected != Some(id) {
                    self.selected = Some(id);
                    self.show_pw = false;
                    self.confirm_delete = false;
                }
            }
            Action::Copy(id, field) => {
                let Some(e) = self.session.as_ref().and_then(|s| s.find(id)) else { return };
                let (text, label, secret) = match field {
                    Field::Url => (e.url.clone(), "網址", false),
                    Field::Username => (e.username.clone(), "帳號", false),
                    Field::Password => (e.password.clone(), "密碼", true),
                };
                if text.is_empty() {
                    self.set_status(format!("這筆沒有{label}"), true);
                    return;
                }
                self.copy_to_clipboard(text, label, secret);
            }
            Action::New => {
                self.draft = Some(Entry::default());
                self.show_pw = false;
                self.confirm_delete = false;
            }
            Action::Edit(id) => {
                if let Some(e) = self.session.as_ref().and_then(|s| s.find(id)) {
                    self.draft = Some(e.clone());
                    self.show_pw = false;
                    self.confirm_delete = false;
                }
            }
            Action::Delete(id) => {
                let Some(session) = self.session.as_mut() else { return };
                session.data.entries.retain(|e| e.id != id);
                let result = session.save();
                self.selected = None;
                self.confirm_delete = false;
                self.report_save(result, "已刪除");
            }
            Action::SaveDraft => self.save_draft(),
            Action::CancelDraft => {
                self.draft = None;
                self.show_pw = false;
                self.focus_search = true;
            }
            Action::Lock => self.lock(),
            Action::Import => self.import_csv(),
            Action::AskExport => self.confirm_export = true,
            Action::DoExport => {
                self.confirm_export = false;
                self.export_csv();
            }
            Action::OpenSecurity => {
                let mut form = SecurityForm::default();
                if let Some(q) = self.session.as_ref().and_then(|s| s.recovery_question()) {
                    form.question = q.to_string();
                }
                self.security = Some(form);
            }
            Action::SubmitSecurity => self.submit_security(),
        }
    }

    fn save_draft(&mut self) {
        let Some(mut draft) = self.draft.take() else { return };
        if draft.title.trim().is_empty() {
            self.draft = Some(draft);
            self.set_status("名稱不可空白", true);
            return;
        }
        let Some(session) = self.session.as_mut() else { return };
        let id = if draft.id == 0 {
            let id = session.next_id();
            draft.id = id;
            session.data.entries.push(draft);
            id
        } else {
            let id = draft.id;
            if let Some(slot) = session.data.entries.iter_mut().find(|e| e.id == id) {
                *slot = draft;
            }
            id
        };
        let result = session.save();
        self.selected = Some(id);
        self.show_pw = false;
        self.focus_search = true;
        self.report_save(result, "已儲存");
    }

    fn submit_security(&mut self) {
        let (Some(form), Some(session)) = (self.security.as_mut(), self.session.as_mut()) else { return };
        if !session.verify_password(&form.current) {
            form.error = Some("目前主密碼不正確".into());
            return;
        }
        let changing = !form.new1.is_empty() || !form.new2.is_empty();
        if changing {
            if form.new1.chars().count() < MIN_MASTER_LEN {
                form.error = Some(format!("新主密碼至少需要 {MIN_MASTER_LEN} 個字元"));
                return;
            }
            if form.new1 != form.new2 {
                form.error = Some("兩次輸入的新主密碼不一致".into());
                return;
            }
        }
        if form.question.trim().is_empty() || vault::normalize_answer(&form.answer).is_empty() {
            form.error = Some("請填寫找回問題與答案".into());
            return;
        }
        let master = if changing { &form.new1 } else { &form.current };
        if vault::normalize_answer(&form.answer) == master.to_lowercase() {
            form.error = Some("找回答案不可以和主密碼相同".into());
            return;
        }
        let result = if changing {
            session.change_password(&form.new1, Some((&form.question, &form.answer)))
        } else {
            session.set_recovery(&form.current, &form.question, &form.answer)
        };
        match result {
            Ok(()) => {
                self.security = None;
                self.set_status(if changing { "主密碼與找回問題已更新" } else { "找回問題已更新" }, false);
            }
            Err(e) => form.error = Some(e),
        }
    }

    fn import_csv(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("選擇要匯入的 CSV（UTF-8）")
            .add_filter("CSV", &["csv"])
            .pick_file()
        else {
            return;
        };
        let entries = match vault::parse_csv(&path) {
            Ok(v) => v,
            Err(e) => {
                self.set_status(format!("匯入失敗：{e}"), true);
                return;
            }
        };
        let Some(session) = self.session.as_mut() else { return };
        let n = entries.len();
        for mut e in entries {
            e.id = session.next_id();
            session.data.entries.push(e);
        }
        let result = session.save();
        self.last_activity = Instant::now();
        self.report_save(result, &format!("已匯入 {n} 筆。確認無誤後，記得刪除原本的明碼檔案"));
    }

    fn export_csv(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("匯出 CSV（未加密）")
            .add_filter("CSV", &["csv"])
            .set_file_name("vault-export.csv")
            .save_file()
        else {
            return;
        };
        self.last_activity = Instant::now();
        let Some(session) = self.session.as_ref() else { return };
        match vault::write_csv(&path, &session.data.entries) {
            Ok(()) => self.set_status(format!("已匯出到 {}（未加密，請妥善保管）", path.display()), false),
            Err(e) => self.set_status(format!("匯出失敗：{e}"), true),
        }
    }

    fn lock(&mut self) {
        self.session = None; // Entry 在 drop 時會清零
        self.draft = None;
        self.search.zeroize();
        self.selected = None;
        self.show_pw = false;
        self.confirm_delete = false;
        self.confirm_export = false;
        self.security = None;
        self.recover = None;
        self.login_error = None;
        self.clear_copied_secret();
    }

    fn copy_to_clipboard(&mut self, text: String, label: &str, secret: bool) {
        let result = arboard::Clipboard::new().and_then(|mut cb| set_clipboard(&mut cb, &text, secret));
        match result {
            Ok(()) if secret => {
                self.set_status(
                    format!("已複製{label}，{} 秒後自動清除剪貼簿", CLIPBOARD_CLEAR.as_secs()),
                    false,
                );
                if let Some(mut old) = self.copied_secret.replace(text.clone()) {
                    old.zeroize();
                }
                spawn_clipboard_clear(text);
            }
            Ok(()) => self.set_status(format!("已複製{label}"), false),
            Err(e) => self.set_status(format!("複製失敗：{e}"), true),
        }
    }

    fn clear_copied_secret(&mut self) {
        if let Some(mut s) = self.copied_secret.take() {
            clear_clipboard_if(&s);
            s.zeroize();
        }
    }

    fn filtered_ids(&self) -> Vec<u64> {
        let Some(s) = self.session.as_ref() else { return Vec::new() };
        let terms: Vec<String> = self.search.split_whitespace().map(str::to_lowercase).collect();
        let mut hits: Vec<(String, u64)> = s
            .data
            .entries
            .iter()
            .filter(|e| matches_terms(e, &terms))
            .map(|e| (e.title.to_lowercase(), e.id))
            .collect();
        hits.sort();
        hits.into_iter().map(|(_, id)| id).collect()
    }

    fn set_status(&mut self, text: impl Into<String>, error: bool) {
        self.status = Some(Status { text: text.into(), at: Instant::now(), error });
    }

    fn report_save(&mut self, result: Result<(), String>, ok_msg: &str) {
        match result {
            Ok(()) => self.set_status(ok_msg, false),
            Err(e) => self.set_status(format!("儲存失敗：{e}"), true),
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if ctx.input(|i| !i.events.is_empty()) {
            self.last_activity = Instant::now();
        }
        if self.session.is_some() && self.last_activity.elapsed() >= AUTO_LOCK {
            self.lock();
            self.login_error = Some("閒置超過 5 分鐘，已自動鎖定".into());
        }
        if self.session.is_some() {
            self.ui_main(ctx);
        } else {
            self.ui_login(ctx);
        }
        // 讓自動鎖定的計時在沒有操作時也會持續檢查
        ctx.request_repaint_after(Duration::from_secs(1));
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // 關閉程式時，若剪貼簿裡還是剛複製的密碼就清掉
        self.clear_copied_secret();
    }
}

// ───────────────────────── 畫面元件 ─────────────────────────

fn edit_form(ui: &mut egui::Ui, d: &mut Entry, show_pw: &mut bool, action: &mut Option<Action>) {
    let p = theme::palette(ui.ctx());
    ui.label(RichText::new(if d.id == 0 { "新增帳號" } else { "編輯帳號" }).font(theme::bold(22.0)).color(p.text));
    ui.add_space(14.0);

    fn field(text: &mut String) -> TextEdit<'_> {
        TextEdit::singleline(text).margin(Vec2::new(10.0, 6.0))
    }
    let label_w = 56.0;
    let row = |ui: &mut egui::Ui, label: &str, body: &mut dyn FnMut(&mut egui::Ui)| {
        ui.horizontal(|ui| {
            ui.add_sized([label_w, 30.0], egui::Label::new(RichText::new(label).color(p.text2)));
            body(ui);
        });
    };

    theme::card(&p).inner_margin(Margin::symmetric(14.0, 12.0)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        // 卡片裡的輸入框用主背景色，才看得出欄位範圍
        ui.visuals_mut().extreme_bg_color = p.bg;
        let w = (ui.available_width() - label_w - 8.0).max(200.0);
        row(ui, "名稱 *", &mut |ui| {
            ui.add(field(&mut d.title).hint_text("例如：Zendesk 後台").desired_width(w));
        });
        row(ui, "網址", &mut |ui| {
            ui.add(field(&mut d.url).hint_text("https://…").desired_width(w));
        });
        row(ui, "帳號", &mut |ui| {
            ui.add(field(&mut d.username).desired_width(w));
        });
        row(ui, "密碼", &mut |ui| {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.add(theme::small_button("產生")).on_hover_text("產生 20 字元隨機密碼").clicked() {
                    d.password.zeroize();
                    d.password = vault::generate_password(20);
                    *show_pw = true;
                }
                if ui.add(theme::small_button(if *show_pw { "隱藏" } else { "顯示" })).clicked() {
                    *show_pw = !*show_pw;
                }
                ui.add(
                    field(&mut d.password)
                        .password(!*show_pw)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(ui.available_width()),
                );
            });
        });
        row(ui, "標籤", &mut |ui| {
            ui.add(field(&mut d.tags).hint_text("用空白或逗號分隔，例如：客服 正式環境").desired_width(w));
        });
        ui.horizontal_top(|ui| {
            ui.add_sized([label_w, 30.0], egui::Label::new(RichText::new("備註").color(p.text2)));
            ui.add(
                TextEdit::multiline(&mut d.notes)
                    .margin(Vec2::new(10.0, 6.0))
                    .desired_rows(5)
                    .desired_width(w),
            );
        });
    });

    ui.add_space(16.0);
    ui.horizontal(|ui| {
        if ui.add(theme::primary_button("儲存", &p).min_size(Vec2::new(96.0, 34.0))).on_hover_text("Ctrl+S").clicked() {
            *action = Some(Action::SaveDraft);
        }
        if ui.add(egui::Button::new("取消").min_size(Vec2::new(80.0, 34.0))).clicked() {
            *action = Some(Action::CancelDraft);
        }
    });
}

fn detail_view(
    ui: &mut egui::Ui,
    e: &Entry,
    show_pw: &mut bool,
    confirm_delete: &mut bool,
    action: &mut Option<Action>,
) {
    let p = theme::palette(ui.ctx());
    let title = if e.title.is_empty() { "(未命名)" } else { e.title.as_str() };
    let tags: Vec<&str> = e
        .tags
        .split(|c: char| c == ',' || c == '，' || c.is_whitespace())
        .filter(|t| !t.is_empty())
        .collect();

    // 標題區：頭像 + 名稱 + 標籤
    ui.horizontal(|ui| {
        theme::avatar(ui, title, 52.0);
        ui.add_space(6.0);
        ui.vertical(|ui| {
            ui.add_space(if tags.is_empty() { 12.0 } else { 2.0 });
            ui.label(RichText::new(title).font(theme::bold(22.0)).color(p.text));
            if !tags.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    for t in &tags {
                        theme::tag_chip(ui, t, &p);
                    }
                });
            }
        });
    });
    ui.add_space(18.0);

    // 快速操作列：選取後不用進編輯就能複製／顯示；horizontal_wrapped 在窄視窗會自動換行，不會被切掉
    ui.horizontal_wrapped(|ui| {
        let size = Vec2::new(0.0, 34.0);
        let pw_btn = theme::primary_button("🔑  複製密碼", &p).min_size(Vec2::new(120.0, 34.0));
        if ui.add_enabled(!e.password.is_empty(), pw_btn).on_hover_text("30 秒後自動清除剪貼簿").clicked() {
            *action = Some(Action::Copy(e.id, Field::Password));
        }
        if ui.add_enabled(!e.username.is_empty(), egui::Button::new("👤  複製帳號").min_size(size)).clicked() {
            *action = Some(Action::Copy(e.id, Field::Username));
        }
        let eye = if *show_pw { "🙈  隱藏密碼" } else { "👁  顯示密碼" };
        if ui.add(egui::Button::new(eye).min_size(size)).clicked() {
            *show_pw = !*show_pw;
        }
    });
    ui.add_space(18.0);

    // 欄位卡片：標籤在左、按鈕靠右先排、欄位吃剩下的寬度 → 視窗再窄按鈕也看得到。
    // 內容區太窄時改成兩行：「標籤 + 按鈕」一行、值在下一行，避免值被擠到看不見。
    let narrow = ui.available_width() < 470.0;
    let shown = *show_pw;
    let row = |ui: &mut egui::Ui,
               label: &str,
               buttons: &mut dyn FnMut(&mut egui::Ui),
               value: &mut dyn FnMut(&mut egui::Ui)| {
        if narrow {
            ui.horizontal(|ui| {
                ui.set_min_height(34.0);
                ui.label(RichText::new(label).color(p.text2));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| buttons(ui));
            });
            value(ui);
            ui.add_space(4.0);
        } else {
            ui.horizontal(|ui| {
                ui.set_min_height(38.0);
                ui.add_sized([48.0, 24.0], egui::Label::new(RichText::new(label).color(p.text2)));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    buttons(ui);
                    value(ui);
                });
            });
        }
    };
    // 唯讀欄位：無外框，看起來像文字但可以選取
    fn value<'t>(text: &'t mut &str) -> TextEdit<'t> {
        TextEdit::singleline(text).frame(false).margin(Vec2::new(4.0, 2.0))
    }

    theme::card(&p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        row(
            ui,
            "帳號",
            &mut |ui| copy_button(ui, action, e.id, Field::Username, !e.username.is_empty()),
            &mut |ui| {
                let mut v = e.username.as_str();
                ui.add(value(&mut v).desired_width(ui.available_width()));
            },
        );
        theme::hairline(ui);
        let mut toggle = false;
        row(
            ui,
            "密碼",
            &mut |ui| {
                if ui.add(theme::small_button(if shown { "隱藏" } else { "顯示" })).clicked() {
                    toggle = true;
                }
                copy_button(ui, action, e.id, Field::Password, !e.password.is_empty());
            },
            &mut |ui| {
                let mut v = e.password.as_str();
                ui.add(
                    value(&mut v)
                        .password(!shown)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(ui.available_width()),
                );
            },
        );
        if toggle {
            *show_pw = !*show_pw;
        }
        theme::hairline(ui);
        row(
            ui,
            "網址",
            &mut |ui| {
                // 網址用唯讀欄位顯示（太長會被裁切而不是壓到按鈕），可開啟的另給「開啟」鈕
                if e.url.starts_with("http://") || e.url.starts_with("https://") {
                    if ui.add(theme::small_button("開啟")).clicked() {
                        ui.ctx().open_url(egui::OpenUrl::new_tab(e.url.as_str()));
                    }
                }
                copy_button(ui, action, e.id, Field::Url, !e.url.is_empty());
            },
            &mut |ui| {
                let mut v = e.url.as_str();
                let color = if e.url.is_empty() { p.text3 } else { p.accent };
                ui.add(value(&mut v).text_color(color).hint_text("—").desired_width(ui.available_width()));
            },
        );
    });

    if !e.notes.is_empty() {
        ui.add_space(16.0);
        theme::section_label(ui, "備註", &p);
        theme::card(&p).inner_margin(Margin::symmetric(14.0, 10.0)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let mut v = e.notes.as_str();
            ui.add(TextEdit::multiline(&mut v).frame(false).desired_rows(3).desired_width(f32::INFINITY));
        });
    }

    ui.add_space(22.0);
    ui.horizontal(|ui| {
        if ui.add(egui::Button::new("✏  編輯").min_size(Vec2::new(80.0, 32.0))).clicked() {
            *action = Some(Action::Edit(e.id));
        }
        if *confirm_delete {
            ui.add_space(8.0);
            ui.label(RichText::new("確定要刪除這筆嗎？").color(p.error));
            if ui.add(theme::danger_button("確定刪除", &p).min_size(Vec2::new(0.0, 32.0))).clicked() {
                *action = Some(Action::Delete(e.id));
            }
            if ui.add(egui::Button::new("取消").min_size(Vec2::new(0.0, 32.0))).clicked() {
                *confirm_delete = false;
            }
        } else {
            let del = egui::Button::new(RichText::new("🗑  刪除").color(p.error)).min_size(Vec2::new(80.0, 32.0));
            if ui.add(del).clicked() {
                *confirm_delete = true;
            }
        }
    });
}

fn empty_view(ui: &mut egui::Ui, total: usize, logo: &egui::TextureHandle, action: &mut Option<Action>) {
    let p = theme::palette(ui.ctx());
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.18).max(40.0));
        if total == 0 {
            ui.add(egui::Image::new((logo.id(), Vec2::splat(64.0))));
            ui.add_space(10.0);
            ui.label(RichText::new("保險箱還是空的").font(theme::bold(20.0)).color(p.text));
            ui.add_space(2.0);
            ui.label(RichText::new("新增第一筆帳號，或從 CSV 一次匯入").color(p.text2));
            ui.add_space(14.0);
            if ui.add(theme::primary_button("＋ 新增第一筆", &p).min_size(Vec2::new(150.0, 36.0))).clicked() {
                *action = Some(Action::New);
            }
            ui.add_space(6.0);
            ui.label(RichText::new("匯入：右上角「⚙ 更多 → 從 CSV 匯入」").size(12.5).color(p.text3));
        } else {
            ui.label(RichText::new("🔍").size(40.0).color(p.text3));
            ui.add_space(6.0);
            ui.label(RichText::new("沒有符合的結果").font(theme::bold(18.0)).color(p.text));
            ui.label(RichText::new("換個關鍵字試試，或按 Esc 清除搜尋").color(p.text2));
        }
    });
}

fn copy_button(ui: &mut egui::Ui, action: &mut Option<Action>, id: u64, field: Field, enabled: bool) {
    if ui.add_enabled(enabled, theme::small_button("複製")).clicked() {
        *action = Some(Action::Copy(id, field));
    }
}


// ───────────────────────── 工具函式 ─────────────────────────

/// 主密碼專用輸入框：
/// 1. 取得焦點時停用輸入法（IME），中文輸入法開著也只會打出英數字元
/// 2. 再過濾掉非 ASCII 可列印字元當作保險
/// 回傳 (Response, 是否有字元被過濾掉)
fn password_field(ui: &mut egui::Ui, text: &mut String, hint: &str, width: f32) -> (egui::Response, bool) {
    let resp = ui.add(
        TextEdit::singleline(text)
            .password(true)
            .hint_text(hint)
            .margin(Vec2::new(10.0, 7.0))
            .desired_width(width),
    );
    if resp.has_focus() {
        // egui-winit 看到 ime == None 時會呼叫 set_ime_allowed(false)，把視窗的 IME 關掉
        ui.ctx().output_mut(|o| o.ime = None);
    }
    let before = text.len();
    text.retain(|c| c.is_ascii_graphic() || c == ' ');
    (resp, text.len() != before)
}

fn matches_terms(e: &Entry, terms: &[String]) -> bool {
    if terms.is_empty() {
        return true;
    }
    let hay = [&e.title, &e.username, &e.url, &e.tags, &e.notes]
        .iter()
        .map(|s| s.to_lowercase())
        .collect::<Vec<_>>()
        .join("\n");
    terms.iter().all(|t| hay.contains(t.as_str()))
}

fn set_clipboard(cb: &mut arboard::Clipboard, text: &str, secret: bool) -> Result<(), arboard::Error> {
    #[cfg(windows)]
    {
        if secret {
            // ExcludeClipboardContentFromMonitorProcessing：不進 Win+V 歷程、不同步雲端，
            // 遵守此標記的第三方剪貼簿管理工具（如 Ditto）也會略過不記錄
            use arboard::SetExtWindows;
            return cb.set().exclude_from_monitoring().text(text.to_owned());
        }
    }
    let _ = secret;
    cb.set_text(text.to_owned())
}

fn spawn_clipboard_clear(mut secret: String) {
    std::thread::spawn(move || {
        std::thread::sleep(CLIPBOARD_CLEAR);
        clear_clipboard_if(&secret);
        secret.zeroize();
    });
}

fn clear_clipboard_if(secret: &str) {
    if let Ok(mut cb) = arboard::Clipboard::new() {
        if cb.get_text().map(|t| t == secret).unwrap_or(false) {
            let _ = cb.clear();
        }
    }
}

/// 預設把 vault.dat 放在 exe 旁邊（可攜）；也可用第一個參數指定路徑。
fn default_vault_path() -> PathBuf {
    if let Some(arg) = std::env::args().nth(1) {
        return PathBuf::from(arg);
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("vault.dat")))
        .unwrap_or_else(|| PathBuf::from("vault.dat"))
}
