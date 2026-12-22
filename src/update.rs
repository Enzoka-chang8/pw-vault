//! 版本更新：只有使用者按下「檢查更新」時才會連網。
//!
//! 流程：
//! 1. 讀取 repo 裡的 `update/latest.minisig`（發佈者在自己電腦上簽章後才推送）。
//! 2. 版本比目前新，使用者按「下載並安裝」後才下載 exe。
//! 3. 用編進程式的公鑰驗證 exe 內容與版本號，通過才替換；任何一步失敗都維持原本的版本。
//!
//! 私鑰不在 GitHub 上，所以即使 GitHub 帳號被盜，換上去的假 exe 也過不了驗證。

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Duration;

use minisign_verify::{PublicKey, Signature};

const SIG_URL: &str = "https://raw.githubusercontent.com/Enzoka-chang8/pw-vault/main/update/latest.minisig";
const EXE_URL: &str = "https://github.com/Enzoka-chang8/pw-vault/releases/download";

/// 可信任的公鑰：主金鑰與備用金鑰，任一把簽的都接受。
const PUBLIC_KEYS: [&str; 2] = [include_str!("../keys/main.pub"), include_str!("../keys/backup.pub")];

const MAX_SIG: u64 = 8 * 1024;
const MAX_EXE: u64 = 100 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(u32, u32, u32);

impl Version {
    pub fn current() -> Self {
        Self::parse(env!("CARGO_PKG_VERSION")).expect("Cargo.toml 的版本號格式錯誤")
    }

    fn parse(s: &str) -> Option<Self> {
        let mut it = s.split('.').map(|p| {
            let digits = !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| p.parse().ok()).flatten()
        });
        let v = Self(it.next()??, it.next()??, it.next()??);
        it.next().is_none().then_some(v)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// 有新版可用。此時簽章還沒對過檔案，版本號只用來顯示與決定下載網址。
#[derive(Clone)]
pub struct Offer {
    pub version: Version,
    sig: String,
}

pub enum State {
    Checking(Receiver<Result<Option<Offer>, String>>),
    UpToDate,
    Available(Offer),
    /// 第二個欄位是下載進度 0.0～1.0；伺服器沒提供檔案大小時維持 0
    Installing(Receiver<Msg>, f32),
    /// 已替換完成，重新啟動後生效
    Ready(PathBuf),
    Failed(String),
}

pub enum Msg {
    Progress(f32),
    /// 下載並驗證完成，即將替換。送不出去代表使用者已取消。
    Verified,
    Done(Result<PathBuf, String>),
}

impl State {
    pub fn check(wake: impl Fn() + Send + 'static) -> Self {
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(find_update());
            wake();
        });
        State::Checking(rx)
    }

    pub fn install(offer: Offer, wake: impl Fn() + Send + 'static) -> Self {
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let progress = |p| {
                let alive = tx.send(Msg::Progress(p)).is_ok();
                wake();
                alive
            };
            let result = download(&offer, &progress).and_then(|exe| {
                // 使用者關掉視窗後 rx 就不存在了，這時不可以再動到 exe
                tx.send(Msg::Verified).map_err(|_| "已取消".to_string())?;
                let path = std::env::current_exe().map_err(|e| format!("找不到程式位置：{e}"))?;
                replace_exe(&path, &exe)?;
                Ok(path)
            });
            let _ = tx.send(Msg::Done(result));
            wake();
        });
        State::Installing(rx, 0.0)
    }

    /// 開發用：直接產生各種狀態，方便截圖檢查畫面。
    #[cfg(debug_assertions)]
    pub fn sample(name: &str) -> Option<Self> {
        Some(match name {
            "update-latest" => State::UpToDate,
            "update-available" => State::Available(Offer { version: Version(9, 9, 9), sig: String::new() }),
            "update-installing" => {
                let (tx, rx) = channel();
                std::mem::forget(tx);
                State::Installing(rx, 0.42)
            }
            "update-ready" => State::Ready(PathBuf::from("pw-vault.exe")),
            "update-failed" => State::Failed(verify(b"", "", &[], Version::current()).unwrap_err()),
            _ => return None,
        })
    }

    /// 每個畫面更新時呼叫，接收背景工作的結果。
    pub fn poll(&mut self) {
        let next = match self {
            State::Checking(rx) => rx.try_recv().ok().map(|r| match r {
                Ok(Some(offer)) => State::Available(offer),
                Ok(None) => State::UpToDate,
                Err(e) => State::Failed(e),
            }),
            State::Installing(rx, progress) => rx.try_iter().find_map(|m| match m {
                Msg::Progress(p) => {
                    *progress = p;
                    None
                }
                Msg::Verified => None,
                Msg::Done(Ok(path)) => Some(State::Ready(path)),
                Msg::Done(Err(e)) => Some(State::Failed(e)),
            }),
            _ => None,
        };
        if let Some(s) = next {
            *self = s;
        }
    }
}

fn trusted_keys() -> Vec<PublicKey> {
    PUBLIC_KEYS.iter().filter_map(|k| PublicKey::decode(k).ok()).collect()
}

fn find_update() -> Result<Option<Offer>, String> {
    if trusted_keys().is_empty() {
        return Err("這個版本沒有內建更新金鑰，請到 GitHub 手動下載".into());
    }
    let Some(raw) = fetch(SIG_URL, MAX_SIG, &|_| true)? else { return Ok(None) }; // 還沒有任何簽過章的版本
    let sig = String::from_utf8(raw).map_err(|_| "更新資訊格式錯誤".to_string())?;
    let version = signed_version(&Signature::decode(&sig).map_err(|_| "更新資訊格式錯誤".to_string())?)?;
    Ok((version > Version::current()).then_some(Offer { version, sig }))
}

fn download(offer: &Offer, progress: &dyn Fn(f32) -> bool) -> Result<Vec<u8>, String> {
    let url = format!("{EXE_URL}/v{}/pw-vault.exe", offer.version);
    let exe = fetch(&url, MAX_EXE, progress)?.ok_or("找不到新版的檔案，請稍後再試")?;
    verify(&exe, &offer.sig, &trusted_keys(), Version::current())?;
    Ok(exe)
}

/// 簽章註解的固定格式：`pw-vault version=1.2.3`
fn signed_version(sig: &Signature) -> Result<Version, String> {
    sig.trusted_comment()
        .strip_prefix("pw-vault version=")
        .and_then(Version::parse)
        .ok_or_else(|| "更新資訊格式錯誤".into())
}

/// 驗證檔案內容與簽章註解（含版本號），並拒絕降版。
fn verify(exe: &[u8], sig: &str, keys: &[PublicKey], current: Version) -> Result<Version, String> {
    let sig = Signature::decode(sig).map_err(|_| "更新資訊格式錯誤".to_string())?;
    if !keys.iter().any(|k| k.verify(exe, &sig, false).is_ok()) {
        return Err("簽章驗證失敗，檔案可能被竄改，已停止更新。目前的版本沒有變動".into());
    }
    let version = signed_version(&sig)?;
    if version <= current {
        return Err("下載到的不是較新的版本，已停止更新".into());
    }
    Ok(version)
}

/// 下載到記憶體。404 回傳 None。`progress` 回傳 false 代表使用者已取消，立刻停止。
fn fetch(url: &str, max: u64, progress: &dyn Fn(f32) -> bool) -> Result<Option<Vec<u8>>, String> {
    let tls = native_tls::TlsConnector::new().map_err(|e| format!("無法建立安全連線：{e}"))?;
    let agent = ureq::AgentBuilder::new()
        .tls_connector(Arc::new(tls))
        .https_only(true)
        .try_proxy_from_env(true)
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(20))
        .user_agent("pw-vault")
        .build();
    let resp = match agent.get(url).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(404, _)) => return Ok(None),
        Err(ureq::Error::Status(code, _)) => return Err(format!("伺服器回應錯誤（{code}），請稍後再試")),
        Err(ureq::Error::Transport(e)) => return Err(format!("無法連線到 GitHub，請檢查網路或公司防火牆（{}）", e.kind())),
    };
    let total: Option<usize> = resp.header("Content-Length").and_then(|s| s.parse().ok());
    let mut reader = resp.into_reader();
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("下載中斷，請再試一次：{e}")),
        };
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() as u64 > max {
            return Err("下載的檔案大小異常，已停止更新".into());
        }
        let ratio = total.map_or(0.0, |t| (out.len() as f32 / t.max(1) as f32).min(1.0));
        if !progress(ratio) {
            return Err("已取消".into());
        }
    }
    Ok(Some(out))
}

/// 舊版保留的位置：pw-vault.exe → pw-vault.old.exe
pub fn backup_path(exe: &Path) -> PathBuf {
    exe.with_extension("old.exe")
}

/// 替換執行中的 exe。Windows 不能覆寫執行中的檔案，但可以改名，所以先把舊版改名再放入新版。
fn replace_exe(path: &Path, new: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("new.tmp");
    let old = backup_path(path);
    let fail = |step: &str, e: std::io::Error| {
        let _ = fs::remove_file(&tmp);
        format!("{step}失敗，目前的版本沒有變動：{e}")
    };
    fs::write(&tmp, new).map_err(|e| fail("寫入新版", e))?;
    fs::rename(path, &old).map_err(|e| fail("備份舊版", e))?;
    if let Err(e) = fs::rename(&tmp, path) {
        return Err(match fs::rename(&old, path) {
            Ok(()) => fail("替換", e),
            Err(_) => format!("替換失敗，請手動把 {} 改名為 {}", old.display(), path.display()),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // 測試專用金鑰簽的樣本（私鑰已丟棄，和正式金鑰無關）
    const PAYLOAD: &[u8] = b"fake exe content for tests";
    const KEY_A: &str = include_str!("../tests/update/a.pub");
    const KEY_B: &str = include_str!("../tests/update/b.pub");
    const GOOD: &str = include_str!("../tests/update/good.minisig"); // version=1.3.0
    const OTHER: &str = include_str!("../tests/update/other.minisig"); // 用途不符的註解

    fn keys(k: &[&str]) -> Vec<PublicKey> {
        k.iter().map(|k| PublicKey::decode(k).unwrap()).collect()
    }

    #[test]
    fn accepts_either_trusted_key() {
        let v = Version(1, 2, 0);
        assert_eq!(verify(PAYLOAD, GOOD, &keys(&[KEY_A]), v), Ok(Version(1, 3, 0)));
        assert_eq!(verify(PAYLOAD, GOOD, &keys(&[KEY_B, KEY_A]), v), Ok(Version(1, 3, 0)));
    }

    #[test]
    fn rejects_forged_updates() {
        let v = Version(1, 2, 0);
        let a = keys(&[KEY_A]);
        // 內容被改、金鑰不對、沒有金鑰
        assert!(verify(b"evil exe content for tests", GOOD, &a, v).is_err());
        assert!(verify(PAYLOAD, GOOD, &keys(&[KEY_B]), v).is_err());
        assert!(verify(PAYLOAD, GOOD, &[], v).is_err());
        // 把舊檔案的簽章改成較新的版本號
        let bumped = GOOD.replace("version=1.3.0", "version=9.9.9");
        assert_ne!(bumped, GOOD);
        assert!(verify(PAYLOAD, &bumped, &a, v).is_err());
        // 簽章有效但不是給更新用的
        assert!(verify(PAYLOAD, OTHER, &a, v).is_err());
        assert!(verify(PAYLOAD, "garbage", &a, v).is_err());
    }

    #[test]
    fn rejects_same_or_older_version() {
        for v in [Version(1, 3, 0), Version(1, 10, 0), Version(2, 0, 0)] {
            assert!(verify(PAYLOAD, GOOD, &keys(&[KEY_A]), v).is_err());
        }
    }

    #[test]
    fn version_parsing() {
        assert_eq!(Version::parse("1.10.2"), Some(Version(1, 10, 2)));
        assert!(Version(1, 10, 0) > Version(1, 9, 9));
        for bad in ["", "1", "1.2", "1.2.3.4", "v1.2.3", "1.2.x", "1..3", "1.2.+3", "1.2.3/../../x"] {
            assert_eq!(Version::parse(bad), None, "{bad}");
        }
        Version::current();
    }

    /// 內建的公鑰要嘛還沒設定（空檔），要嘛必須能解析。
    #[test]
    fn embedded_keys_are_valid() {
        for k in PUBLIC_KEYS {
            assert!(k.trim().is_empty() || PublicKey::decode(k).is_ok());
        }
    }

    #[cfg(windows)]
    #[test]
    fn replaces_a_running_exe() {
        let dir = std::env::temp_dir().join(format!("pwv-update-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("app.exe");
        fs::copy(r"C:\Windows\System32\PING.EXE", &exe).unwrap();
        let original = fs::read(&exe).unwrap();
        let mut child = std::process::Command::new(&exe)
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // 連續更新兩次：第二次要能覆蓋上次留下的 .old.exe（那時舊程式已關閉）
        let first = replace_exe(&exe, b"new 1");
        let backup_ok = fs::read(backup_path(&exe)).map(|b| b == original);
        child.kill().unwrap();
        child.wait().unwrap();
        first.unwrap();
        assert!(backup_ok.unwrap());
        replace_exe(&exe, b"new 2").unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"new 2");
        assert_eq!(fs::read(backup_path(&exe)).unwrap(), b"new 1");
        assert!(!exe.with_extension("new.tmp").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// 會連網，平常不執行：cargo test fetch_from_github -- --ignored
    #[test]
    #[ignore]
    fn fetch_from_github() {
        let ok = |_: f32| true;
        // 小檔：完整下載；大檔：收到第一段後取消，確認有轉址、進度與取消功能
        let raw = "https://raw.githubusercontent.com/Enzoka-chang8/pw-vault/v1.1.0/assets/icon.png";
        assert_eq!(fetch(raw, MAX_EXE, &ok).unwrap().unwrap(), include_bytes!("../assets/icon.png"));
        assert!(fetch(raw, 1000, &ok).is_err()); // 超過大小上限
        let seen = std::cell::Cell::new(0.0);
        let zip = format!("{EXE_URL}/v1.1.0/pw-vault-v1.1.0-windows-x64.zip");
        let cancelled = fetch(&zip, MAX_EXE, &|p| {
            seen.set(p);
            false
        });
        assert_eq!(cancelled, Err("已取消".to_string()));
        assert!(seen.get() > 0.0 && seen.get() < 1.0);
        assert!(fetch(&format!("{EXE_URL}/v0.0.0/none.exe"), MAX_EXE, &ok).unwrap().is_none());
        assert!(fetch("http://example.com/", MAX_EXE, &ok).is_err()); // 不接受未加密連線
    }
}
