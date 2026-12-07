// 把程式 icon 與版本資訊嵌入 exe（檔案總管、工作列、內容 → 詳細資料都會看到）。
// 需要 Windows SDK 的 rc.exe：安裝 Visual Studio Build Tools 時就有；GitHub Actions 的 windows-latest 也內建。
fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/icon.ico")
        .set("FileDescription", "帳密保險箱")
        .set("ProductName", "帳密保險箱")
        .set("OriginalFilename", "pw-vault.exe")
        .set("LegalCopyright", "本專案由 Claude（Anthropic）開發撰寫");
    if let Err(e) = res.compile() {
        // 找不到 rc.exe 時不要讓整個編譯失敗，只是 exe 沒有 icon
        println!("cargo:warning=無法嵌入 exe icon：{e}");
    }
}
