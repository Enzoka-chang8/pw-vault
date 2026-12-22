//! 加密保險箱檔案格式與存取。
//!
//! 檔案格式（v2）：
//!   magic "PVLT"(4) | version(1) | argon2 m_kib(4) | t(4) | p(4)（皆 LE）
//!   | salt(16) | nonce(24)
//!   | 找回區塊旗標(1)：0 = 無；1 = 有，後接：
//!       問題長度(u16) + 問題(UTF-8) | 找回 salt(16) | 找回 nonce(24) | 密文長度(u16) + 密文
//!   | 主資料密文（XChaCha20-Poly1305，含 16 bytes tag）
//!
//! - 主金鑰：Argon2id(主密碼, salt)；整個標頭當 AAD，被竄改就無法解密
//! - 找回區塊：用 Argon2id(正規化後的答案, 找回 salt) 加密「主密碼前兩碼＋後兩碼」，
//!   答對才能解開，且只能得到這 4 個字元，不是完整主密碼
//! - v1（沒有找回區塊）的檔案仍可開啟，存檔時自動升級為 v2

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAGIC: &[u8; 4] = b"PVLT";
const VERSION: u8 = 2;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const MAX_BACKUPS: usize = 20;
const MAX_QUESTION_BYTES: usize = 1000;

#[derive(Serialize, Deserialize, Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct Entry {
    pub id: u64,
    pub title: String,
    pub url: String,
    pub username: String,
    pub password: String,
    pub tags: String,
    pub notes: String,
}

#[derive(Serialize, Deserialize, Default)]
pub struct VaultData {
    pub entries: Vec<Entry>,
    pub next_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // 64 MiB、3 次迭代：一般電腦解鎖約 0.3～1 秒
        Self { m_kib: 64 * 1024, t: 3, p: 1 }
    }
}

impl KdfParams {
    fn is_sane(&self) -> bool {
        (8..=(2 * 1024 * 1024)).contains(&self.m_kib)
            && (1..=10).contains(&self.t)
            && (1..=8).contains(&self.p)
    }
}

// ───────────────────────── 找回問題 ─────────────────────────

#[derive(Clone)]
pub struct Recovery {
    pub question: String,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    ct: Vec<u8>,
}

/// 答案正規化：去頭尾空白、連續空白合一、英文不分大小寫。
pub fn normalize_answer(answer: &str) -> String {
    answer.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

impl Recovery {
    pub fn new(question: &str, answer: &str, master: &str, params: KdfParams) -> Result<Self, String> {
        let question = question.trim();
        let answer = Zeroizing::new(normalize_answer(answer));
        if question.is_empty() || answer.is_empty() {
            return Err("請填寫找回問題與答案".into());
        }
        if question.len() > MAX_QUESTION_BYTES {
            return Err("找回問題太長".into());
        }
        let chars: Vec<char> = master.chars().collect();
        if chars.len() < 4 {
            return Err("主密碼太短，無法建立找回提示".into());
        }
        let head: String = chars[..2].iter().collect();
        let tail: String = chars[chars.len() - 2..].iter().collect();
        let plain = Zeroizing::new(serde_json::to_vec(&(head, tail)).map_err(|e| e.to_string())?);

        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        random_bytes(&mut salt)?;
        random_bytes(&mut nonce)?;
        let key = derive_key(&answer, &salt, params)?;
        let ct = XChaCha20Poly1305::new(Key::from_slice(&key[..]))
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plain, aad: question.as_bytes() })
            .map_err(|_| "加密失敗".to_string())?;
        Ok(Self { question: question.to_string(), salt, nonce, ct })
    }

    /// 答對時回傳（前兩碼, 後兩碼）。
    pub fn reveal(&self, answer: &str, params: KdfParams) -> Result<(String, String), String> {
        let answer = Zeroizing::new(normalize_answer(answer));
        if answer.is_empty() {
            return Err("請輸入答案".into());
        }
        let key = derive_key(&answer, &self.salt, params)?;
        let plain = XChaCha20Poly1305::new(Key::from_slice(&key[..]))
            .decrypt(XNonce::from_slice(&self.nonce), Payload { msg: &self.ct, aad: self.question.as_bytes() })
            .map_err(|_| "答案不正確".to_string())?;
        let plain = Zeroizing::new(plain);
        serde_json::from_slice(&plain).map_err(|_| "找回資料已損毀".to_string())
    }
}

/// 不需主密碼，讀出檔案裡的找回問題（給「忘記主密碼」畫面用）。
pub fn load_recovery(path: &Path) -> Result<Option<(Recovery, KdfParams)>, String> {
    let bytes = fs::read(path).map_err(|e| format!("讀取檔案失敗：{e}"))?;
    let header = parse_header(&bytes)?;
    Ok(header.recovery.map(|r| (r, header.params)))
}

// ───────────────────────── Session ─────────────────────────

pub struct Session {
    path: PathBuf,
    key: Zeroizing<[u8; KEY_LEN]>,
    salt: [u8; SALT_LEN],
    params: KdfParams,
    recovery: Option<Recovery>,
    pub data: VaultData,
}

impl Session {
    /// 建立新的保險箱檔案。recovery = Some((問題, 答案))。
    pub fn create(path: PathBuf, password: &str, recovery: Option<(&str, &str)>) -> Result<Self, String> {
        Self::create_with(path, password, recovery, KdfParams::default())
    }

    pub fn create_with(
        path: PathBuf,
        password: &str,
        recovery: Option<(&str, &str)>,
        params: KdfParams,
    ) -> Result<Self, String> {
        if path.exists() {
            return Err(format!("檔案已存在：{}", path.display()));
        }
        let recovery = match recovery {
            Some((q, a)) => Some(Recovery::new(q, a, password, params)?),
            None => None,
        };
        let mut salt = [0u8; SALT_LEN];
        random_bytes(&mut salt)?;
        let key = derive_key(password, &salt, params)?;
        let session = Self {
            path,
            key,
            salt,
            params,
            recovery,
            data: VaultData { entries: Vec::new(), next_id: 1 },
        };
        session.save()?;
        Ok(session)
    }

    /// 用主密碼開啟既有的保險箱。
    pub fn open(path: PathBuf, password: &str) -> Result<Self, String> {
        let bytes = fs::read(&path).map_err(|e| format!("讀取檔案失敗：{e}"))?;
        let header = parse_header(&bytes)?;
        if bytes.len() < header.len + TAG_LEN {
            return Err("檔案已損毀（長度不足）".into());
        }
        let key = derive_key(password, &header.salt, header.params)?;
        let plain = XChaCha20Poly1305::new(Key::from_slice(&key[..]))
            .decrypt(
                XNonce::from_slice(&header.nonce),
                Payload { msg: &bytes[header.len..], aad: &bytes[..header.len] },
            )
            .map_err(|_| "主密碼錯誤，或檔案已損毀".to_string())?;
        let plain = Zeroizing::new(plain);
        let mut data: VaultData =
            serde_json::from_slice(&plain).map_err(|e| format!("資料內容格式錯誤：{e}"))?;
        let max_id = data.entries.iter().map(|e| e.id).max().unwrap_or(0);
        data.next_id = data.next_id.max(max_id + 1);

        Ok(Self { path, key, salt: header.salt, params: header.params, recovery: header.recovery, data })
    }

    pub fn find(&self, id: u64) -> Option<&Entry> {
        self.data.entries.iter().find(|e| e.id == id)
    }

    pub fn next_id(&mut self) -> u64 {
        let id = self.data.next_id.max(1);
        self.data.next_id = id + 1;
        id
    }

    pub fn recovery_question(&self) -> Option<&str> {
        self.recovery.as_ref().map(|r| r.question.as_str())
    }

    /// 加密後原子性寫入（先寫暫存檔再改名），並保留舊版備份。
    pub fn save(&self) -> Result<(), String> {
        let json = Zeroizing::new(serde_json::to_vec(&self.data).map_err(|e| e.to_string())?);

        let mut nonce = [0u8; NONCE_LEN];
        random_bytes(&mut nonce)?;
        let mut out = build_header(self.params, &self.salt, &nonce, self.recovery.as_ref());
        let ct = XChaCha20Poly1305::new(Key::from_slice(&self.key[..]))
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &json, aad: &out })
            .map_err(|_| "加密失敗".to_string())?;
        out.extend_from_slice(&ct);

        if self.path.exists() {
            backup(&self.path).map_err(|e| format!("建立備份失敗：{e}"))?;
        }
        let tmp = self.path.with_extension("tmp");
        {
            let mut f = fs::File::create(&tmp).map_err(|e| format!("寫入失敗：{e}"))?;
            f.write_all(&out).map_err(|e| format!("寫入失敗：{e}"))?;
            f.sync_all().map_err(|e| format!("寫入失敗：{e}"))?;
        }
        fs::rename(&tmp, &self.path).map_err(|e| format!("更新檔案失敗：{e}"))?;
        Ok(())
    }

    pub fn verify_password(&self, password: &str) -> bool {
        derive_key(password, &self.salt, self.params)
            .map(|k| *k == *self.key)
            .unwrap_or(false)
    }

    /// 換主密碼（同時重建找回提示，因為前後兩碼會跟著變）。存檔失敗時還原。
    pub fn change_password(&mut self, new_password: &str, recovery: Option<(&str, &str)>) -> Result<(), String> {
        let new_recovery = match recovery {
            Some((q, a)) => Some(Recovery::new(q, a, new_password, self.params)?),
            None => None,
        };
        let mut salt = [0u8; SALT_LEN];
        random_bytes(&mut salt)?;
        let key = derive_key(new_password, &salt, self.params)?;
        let old_key = std::mem::replace(&mut self.key, key);
        let old_salt = std::mem::replace(&mut self.salt, salt);
        let old_recovery = std::mem::replace(&mut self.recovery, new_recovery);
        if let Err(e) = self.save() {
            self.key = old_key;
            self.salt = old_salt;
            self.recovery = old_recovery;
            return Err(e);
        }
        Ok(())
    }

    /// 設定／更換找回問題。master 必須是目前的主密碼（呼叫前請先 verify_password）。
    pub fn set_recovery(&mut self, master: &str, question: &str, answer: &str) -> Result<(), String> {
        let new_recovery = Some(Recovery::new(question, answer, master, self.params)?);
        let old = std::mem::replace(&mut self.recovery, new_recovery);
        if let Err(e) = self.save() {
            self.recovery = old;
            return Err(e);
        }
        Ok(())
    }
}

// ───────────────────────── 標頭 ─────────────────────────

struct Header {
    params: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    recovery: Option<Recovery>,
    len: usize,
}

fn build_header(
    params: KdfParams,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    recovery: Option<&Recovery>,
) -> Vec<u8> {
    let mut h = Vec::with_capacity(256);
    h.extend_from_slice(MAGIC);
    h.push(VERSION);
    h.extend_from_slice(&params.m_kib.to_le_bytes());
    h.extend_from_slice(&params.t.to_le_bytes());
    h.extend_from_slice(&params.p.to_le_bytes());
    h.extend_from_slice(salt);
    h.extend_from_slice(nonce);
    match recovery {
        None => h.push(0),
        Some(r) => {
            h.push(1);
            push_blob(&mut h, r.question.as_bytes());
            h.extend_from_slice(&r.salt);
            h.extend_from_slice(&r.nonce);
            push_blob(&mut h, &r.ct);
        }
    }
    h
}

fn push_blob(h: &mut Vec<u8>, data: &[u8]) {
    h.extend_from_slice(&(data.len() as u16).to_le_bytes());
    h.extend_from_slice(data);
}

fn parse_header(bytes: &[u8]) -> Result<Header, String> {
    let mut r = Reader { b: bytes, pos: 0 };
    if r.take(4).ok() != Some(&MAGIC[..]) {
        return Err("這不是有效的保險箱檔案".into());
    }
    let ver = r.u8()?;
    if ver == 0 || ver > VERSION {
        return Err(format!("不支援的檔案版本：{ver}"));
    }
    let params = KdfParams { m_kib: r.u32()?, t: r.u32()?, p: r.u32()? };
    if !params.is_sane() {
        return Err("檔案標頭參數異常，可能已損毀".into());
    }
    let salt = r.array::<SALT_LEN>()?;
    let nonce = r.array::<NONCE_LEN>()?;
    let recovery = if ver >= 2 && r.u8()? == 1 {
        let question = String::from_utf8(r.blob()?.to_vec()).map_err(|_| "檔案已損毀（找回問題）".to_string())?;
        let rsalt = r.array::<SALT_LEN>()?;
        let rnonce = r.array::<NONCE_LEN>()?;
        let ct = r.blob()?.to_vec();
        Some(Recovery { question, salt: rsalt, nonce: rnonce, ct })
    } else {
        None
    };
    Ok(Header { params, salt, nonce, recovery, len: r.pos })
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.b.len())
            .ok_or_else(|| "檔案已損毀（長度不足）".to_string())?;
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, String> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32, String> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn blob(&mut self) -> Result<&'a [u8], String> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

// ───────────────────────── 共用 ─────────────────────────

fn derive_key(password: &str, salt: &[u8; SALT_LEN], p: KdfParams) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    let params = Params::new(p.m_kib, p.t, p.p, Some(KEY_LEN)).map_err(|e| format!("KDF 參數錯誤：{e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password.as_bytes(), salt, &mut key[..])
        .map_err(|e| format!("金鑰衍生失敗：{e}"))?;
    Ok(key)
}

fn random_bytes(buf: &mut [u8]) -> Result<(), String> {
    getrandom::getrandom(buf).map_err(|e| format!("無法取得亂數：{e}"))
}

fn backup(path: &Path) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new(".")).join("backups");
    fs::create_dir_all(&dir)?;
    let ms = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    fs::copy(path, dir.join(format!("vault-{ms:015}.dat")))?;

    let mut files: Vec<PathBuf> = fs::read_dir(&dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("vault-") && n.ends_with(".dat"))
                .unwrap_or(false)
        })
        .collect();
    files.sort();
    while files.len() > MAX_BACKUPS {
        let _ = fs::remove_file(files.remove(0));
    }
    Ok(())
}

/// 隨機密碼的產生規則。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PasswordRules {
    pub len: usize,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for PasswordRules {
    fn default() -> Self {
        Self { len: 20, upper: true, lower: true, digits: true, symbols: true }
    }
}

impl PasswordRules {
    pub const MIN_LEN: usize = 4;
    pub const MAX_LEN: usize = 128;

    /// 勾選的字元種類。已排除容易看錯的 I、O、l、0、1。
    fn sets(&self) -> Vec<&'static [u8]> {
        let all: [(bool, &'static [u8]); 4] = [
            (self.upper, b"ABCDEFGHJKLMNPQRSTUVWXYZ"),
            (self.lower, b"abcdefghijkmnopqrstuvwxyz"),
            (self.digits, b"23456789"),
            (self.symbols, b"!@#$%^&*-_=+?"),
        ];
        all.into_iter().filter(|(on, _)| *on).map(|(_, set)| set).collect()
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(Self::MIN_LEN..=Self::MAX_LEN).contains(&self.len) {
            return Err(format!("位數請輸入 {} 到 {}", Self::MIN_LEN, Self::MAX_LEN));
        }
        if self.sets().is_empty() {
            return Err("請至少勾選一種字元".into());
        }
        Ok(())
    }
}

/// 依規則產生隨機密碼，每個勾選的種類至少出現一次。
pub fn generate_password(rules: &PasswordRules) -> Result<String, String> {
    rules.validate()?;
    let sets = rules.sets();
    let chars = sets.concat();
    let limit = 256 - (256 % chars.len()); // 拒絕取樣，避免偏差
    let mut buf = Zeroizing::new([0u8; 64]);
    loop {
        let mut out = Zeroizing::new(String::with_capacity(rules.len));
        while out.len() < rules.len {
            random_bytes(&mut buf[..])?;
            for &b in buf.iter() {
                if out.len() < rules.len && (b as usize) < limit {
                    out.push(chars[b as usize % chars.len()] as char);
                }
            }
        }
        // 缺少某個種類就整組重抽；不用「補一個字元」的做法，才不會讓分布產生偏差
        if sets.iter().all(|set| out.bytes().any(|b| set.contains(&b))) {
            return Ok(std::mem::take(&mut *out));
        }
    }
}

/// 從 CSV 匯入（需 UTF-8；第一列為欄位名稱，中英文欄名皆可）。
pub fn parse_csv(path: &Path) -> Result<Vec<Entry>, String> {
    let raw = Zeroizing::new(fs::read(path).map_err(|e| format!("讀取失敗：{e}"))?);
    let data: &[u8] = raw.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(raw.as_slice());
    if std::str::from_utf8(data).is_err() {
        return Err("檔案不是 UTF-8 編碼。請在 Excel 用「另存新檔 → CSV UTF-8（逗號分隔）」後再匯入".into());
    }
    let mut rdr = csv::ReaderBuilder::new().flexible(true).trim(csv::Trim::All).from_reader(data);
    let headers = rdr.headers().map_err(|e| format!("讀取標題列失敗：{e}"))?.clone();
    let find = |names: &[&str]| {
        headers.iter().position(|h| {
            let h = h.to_lowercase();
            names.iter().any(|n| h == *n)
        })
    };
    let c_title = find(&["名稱", "title", "name", "系統", "服務", "網站", "site"]);
    let c_url = find(&["網址", "url", "website", "連結", "link"]);
    let c_user = find(&["帳號", "username", "user", "account", "login", "email", "使用者"]);
    let c_pw = find(&["密碼", "password", "pass", "pwd"]);
    let c_tags = find(&["標籤", "tags", "tag", "分類", "category"]);
    let c_notes = find(&["備註", "notes", "note", "說明", "comment"]);
    if c_user.is_none() && c_pw.is_none() {
        return Err("找不到「帳號」或「密碼」欄位。CSV 第一列需為欄位名稱，例如：名稱,網址,帳號,密碼,標籤,備註".into());
    }

    let mut out = Vec::new();
    for rec in rdr.records() {
        let rec = rec.map_err(|e| format!("CSV 格式錯誤：{e}"))?;
        let get = |c: Option<usize>| c.and_then(|i| rec.get(i)).unwrap_or("").to_string();
        let mut e = Entry {
            id: 0,
            title: get(c_title),
            url: get(c_url),
            username: get(c_user),
            password: get(c_pw),
            tags: get(c_tags),
            notes: get(c_notes),
        };
        if e.title.is_empty() && e.url.is_empty() && e.username.is_empty() && e.password.is_empty() {
            continue;
        }
        if e.title.is_empty() {
            e.title = if e.url.is_empty() { e.username.clone() } else { e.url.clone() };
        }
        out.push(e);
    }
    Ok(out)
}

/// 匯出成 CSV（明碼！帶 BOM，讓 Excel 正確顯示中文）。
pub fn write_csv(path: &Path, entries: &[Entry]) -> Result<(), String> {
    let mut buf = Zeroizing::new(vec![0xEF, 0xBB, 0xBF]);
    {
        let mut w = csv::Writer::from_writer(&mut *buf);
        w.write_record(["名稱", "網址", "帳號", "密碼", "標籤", "備註"])
            .map_err(|err| err.to_string())?;
        for e in entries {
            w.write_record([&e.title, &e.url, &e.username, &e.password, &e.tags, &e.notes])
                .map_err(|err| err.to_string())?;
        }
        w.flush().map_err(|err| err.to_string())?;
    }
    fs::write(path, &*buf).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams { m_kib: 1024, t: 1, p: 1 };
    const QA: Option<(&str, &str)> = Some(("第一台機車車牌？", "ABC 1234"));

    fn tmp_vault(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pw-vault-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("vault.dat")
    }

    fn sample(id: u64) -> Entry {
        Entry {
            id,
            title: "Zendesk 後台".into(),
            url: "https://example.zendesk.com".into(),
            username: "agent01".into(),
            password: "p@ss,\"word\"".into(),
            tags: "客服 正式".into(),
            notes: "多行\n備註".into(),
        }
    }

    #[test]
    fn roundtrip_and_wrong_password() {
        let p = tmp_vault("rt");
        let mut s = Session::create_with(p.clone(), "correct horse", QA, FAST).unwrap();
        let id = s.next_id();
        s.data.entries.push(sample(id));
        s.save().unwrap();
        drop(s);

        let s2 = Session::open(p.clone(), "correct horse").unwrap();
        assert_eq!(s2.data.entries.len(), 1);
        assert_eq!(s2.find(id).unwrap().password, "p@ss,\"word\"");
        assert_eq!(s2.recovery_question(), Some("第一台機車車牌？"));
        assert!(s2.data.next_id > id);
        assert!(Session::open(p.clone(), "wrong").is_err());
        assert!(p.parent().unwrap().join("backups").exists());
    }

    #[test]
    fn tampered_file_is_rejected() {
        let p = tmp_vault("tamper");
        Session::create_with(p.clone(), "pw12345678", QA, FAST).unwrap();
        let mut bytes = fs::read(&p).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&p, &bytes).unwrap();
        assert!(Session::open(p.clone(), "pw12345678").is_err());

        // 竄改標頭裡的找回問題，也要讓主資料解不開
        let mut bytes2 = bytes.clone();
        bytes2[last] ^= 1; // 還原
        let q_pos = 4 + 1 + 12 + SALT_LEN + NONCE_LEN + 1 + 2;
        bytes2[q_pos] ^= 1;
        fs::write(&p, &bytes2).unwrap();
        assert!(Session::open(p, "pw12345678").is_err());
    }

    #[test]
    fn recovery_reveals_head_and_tail_only() {
        let p = tmp_vault("recovery");
        Session::create_with(p.clone(), "Secret#2026xy", QA, FAST).unwrap();
        let (rec, params) = load_recovery(&p).unwrap().unwrap();
        assert_eq!(rec.question, "第一台機車車牌？");
        // 大小寫、多餘空白不影響
        assert_eq!(rec.reveal("  abc   1234 ", params).unwrap(), ("Se".to_string(), "xy".to_string()));
        assert!(rec.reveal("abc 1235", params).is_err());
        assert!(rec.reveal("", params).is_err());
    }

    #[test]
    fn no_recovery_when_not_set() {
        let p = tmp_vault("norec");
        Session::create_with(p.clone(), "pw12345678", None, FAST).unwrap();
        assert!(load_recovery(&p).unwrap().is_none());
    }

    #[test]
    fn change_password_updates_recovery() {
        let p = tmp_vault("chpw");
        let mut s = Session::create_with(p.clone(), "old-password", QA, FAST).unwrap();
        assert!(s.verify_password("old-password"));
        assert!(!s.verify_password("nope"));
        s.change_password("NEW-password!", Some(("新問題", "新答案"))).unwrap();
        drop(s);
        assert!(Session::open(p.clone(), "old-password").is_err());
        assert!(Session::open(p.clone(), "NEW-password!").is_ok());
        let (rec, params) = load_recovery(&p).unwrap().unwrap();
        assert_eq!(rec.question, "新問題");
        assert_eq!(rec.reveal("新答案", params).unwrap(), ("NE".to_string(), "d!".to_string()));
    }

    #[test]
    fn set_recovery_later() {
        let p = tmp_vault("setrec");
        let mut s = Session::create_with(p.clone(), "pw12345678", None, FAST).unwrap();
        s.set_recovery("pw12345678", "寵物名字？", "Lucky").unwrap();
        drop(s);
        let (rec, params) = load_recovery(&p).unwrap().unwrap();
        assert_eq!(rec.reveal("lucky", params).unwrap(), ("pw".to_string(), "78".to_string()));
        assert!(Session::open(p, "pw12345678").is_ok());
    }

    #[test]
    fn csv_roundtrip() {
        let p = tmp_vault("csv").with_file_name("export.csv");
        write_csv(&p, &[sample(1)]).unwrap();
        let back = parse_csv(&p).unwrap();
        assert_eq!(back.len(), 1);
        let (a, b) = (&back[0], sample(1));
        assert_eq!((&a.title, &a.url, &a.username), (&b.title, &b.url, &b.username));
        assert_eq!((&a.password, &a.tags, &a.notes), (&b.password, &b.tags, &b.notes));
    }

    /// 開發用：產生示範保險箱（主密碼 Demo12345），平常不會執行。
    /// 用法：$env:PWV_DEMO_PATH="C:\temp\vault.dat"; cargo test make_demo_vault -- --ignored
    #[test]
    #[ignore]
    fn make_demo_vault() {
        let path = PathBuf::from(std::env::var("PWV_DEMO_PATH").expect("請設定 PWV_DEMO_PATH"));
        let _ = fs::remove_file(&path);
        let mut s = Session::create(path, "Demo12345", Some(("示範問題", "示範答案"))).unwrap();
        for (title, user, pw, url) in [
            ("Zendesk 後台", "agent01@example.com", "Zx9!kP2#mQ", "https://example.zendesk.com"),
            ("公司 VPN", "andy.vpn", "Vpn#2026safe", ""),
            ("測試機 SSH", "root", "r00t-Test!", "ssh://10.0.0.1"),
        ] {
            let id = s.next_id();
            s.data.entries.push(Entry {
                id,
                title: title.into(),
                url: url.into(),
                username: user.into(),
                password: pw.into(),
                tags: "示範".into(),
                notes: String::new(),
            });
        }
        s.save().unwrap();
    }

    #[test]
    fn import_template_is_valid() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates").join("import-template.csv");
        let rows = parse_csv(&p).unwrap();
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|e| e.title.starts_with("【範例】")));
        assert_eq!(rows[1].notes, "欄位裡有逗號時,整格要用雙引號包起來");
        assert_eq!(rows[2].password, "pa\"ss\"word");
    }

    #[test]
    fn password_generator() {
        let rules = PasswordRules::default();
        let a = generate_password(&rules).unwrap();
        let b = generate_password(&rules).unwrap();
        assert_eq!(a.len(), 20);
        assert_ne!(a, b);
    }

    #[test]
    fn password_generator_follows_rules() {
        // 16 種勾選組合 × 最短、一般、最長
        for mask in 0..16u8 {
            for len in [PasswordRules::MIN_LEN, 12, PasswordRules::MAX_LEN] {
                let r = PasswordRules {
                    len,
                    upper: mask & 1 != 0,
                    lower: mask & 2 != 0,
                    digits: mask & 4 != 0,
                    symbols: mask & 8 != 0,
                };
                if mask == 0 {
                    assert!(generate_password(&r).is_err());
                    continue;
                }
                for _ in 0..20 {
                    let pw = generate_password(&r).unwrap();
                    assert_eq!(pw.len(), len);
                    // 有勾選的一定出現，沒勾選的一定不出現
                    assert_eq!(pw.chars().any(|c| c.is_ascii_uppercase()), r.upper);
                    assert_eq!(pw.chars().any(|c| c.is_ascii_lowercase()), r.lower);
                    assert_eq!(pw.chars().any(|c| c.is_ascii_digit()), r.digits);
                    assert_eq!(pw.chars().any(|c| c.is_ascii_punctuation()), r.symbols);
                }
            }
        }
        for len in [0, PasswordRules::MIN_LEN - 1, PasswordRules::MAX_LEN + 1] {
            assert!(generate_password(&PasswordRules { len, ..Default::default() }).is_err());
        }
    }
}
