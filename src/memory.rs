// SPDX-License-Identifier: Apache-2.0
//! Local-first JSONL personal memory store (`<state_dir>/memory.jsonl`).
//!
//! Writes atomically via CSPRNG-named `create_new(true)` temp file + `O_NOFOLLOW` + rename,
//! serializes mutations under an exclusive kernel lock (`.memory.jsonl.lock`), refuses symlinked
//! store files, enforces mode `0600` on Unix, reads with a 16 MiB bounded stream, and blocks
//! secret leaks before persisting (`R70-094`).

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MEMORY_FILE_NAME: &str = "memory.jsonl";
pub const MAX_ENTRY_BYTES: usize = 16 * 1024;
pub const MAX_STORE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryEntry {
    pub id: String,
    pub timestamp_unix: u64,
    #[serde(default)]
    pub tags: Vec<String>,
    pub content: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryStats {
    pub path: String,
    pub entries: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone)]
pub struct MemoryStore {
    dir: PathBuf,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(unix)]
fn apply_unix_nofollow(opts: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    const NOFOLLOW_BIT: i32 = 0x8000;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    const NOFOLLOW_BIT: i32 = 0x20000;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    const NOFOLLOW_BIT: i32 = 0x0100;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    const NOFOLLOW_BIT: i32 = 0;

    if NOFOLLOW_BIT != 0 {
        opts.custom_flags(NOFOLLOW_BIT);
    }
}

#[cfg(not(unix))]
fn apply_unix_nofollow(_opts: &mut OpenOptions) {}

/// Opens an existing regular file without following symlinks on Unix (`O_NOFOLLOW`) and rejects
/// symlinks / non-regular files on all platforms (`R70-094`).
pub(crate) fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to follow symlink `{}`", path.display()),
            ));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("`{}` is not a regular file", path.display()),
            ));
        }
        Ok(_) => {}
        Err(err) => return Err(err),
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    apply_unix_nofollow(&mut opts);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("`{}` is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

fn ensure_not_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "refusing to access symlinked memory file `{}`",
            path.display()
        )),
        Ok(meta) if !meta.file_type().is_file() => Err(format!(
            "refusing non-regular memory path `{}`",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cannot stat `{}`: {err}", path.display())),
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlinked state directory `{}`",
                dir.display()
            ));
        }
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| format!("cannot create state directory `{}`: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn random_hex_nonce() -> Result<String, String> {
    let mut raw = [0u8; 16];
    rustls_graviola::default_provider()
        .secure_random
        .fill(&mut raw)
        .map_err(|_| "OS CSPRNG unavailable for temp memory file".to_owned())?;
    Ok(hex::encode(raw))
}

struct MemoryLock {
    _file: File,
}

fn acquire_memory_lock(dir: &Path) -> Result<MemoryLock, String> {
    ensure_private_dir(dir)?;
    let lock_path = dir.join(".memory.jsonl.lock");
    ensure_not_symlink(&lock_path)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    apply_unix_nofollow(&mut opts);
    let handle = opts
        .open(&lock_path)
        .map_err(|e| format!("cannot open memory lock `{}`: {e}", lock_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = handle.set_permissions(fs::Permissions::from_mode(0o600));
    }
    const BACKOFF_MICROS: [u64; 4] = [500, 1_000, 2_000, 5_000];
    for step in 0..410usize {
        match handle.try_lock() {
            Ok(()) => return Ok(MemoryLock { _file: handle }),
            Err(fs::TryLockError::WouldBlock) => {
                let wait = BACKOFF_MICROS[step.min(BACKOFF_MICROS.len() - 1)];
                std::thread::sleep(Duration::from_micros(wait));
            }
            Err(fs::TryLockError::Error(err)) => {
                return Err(format!(
                    "cannot lock memory store `{}`: {err}",
                    lock_path.display()
                ));
            }
        }
    }
    Err(format!(
        "timed out waiting for exclusive memory lock `{}`",
        lock_path.display()
    ))
}

fn tokenize(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| part.len() >= 2)
        .collect()
}

/// Detects raw credential/secret shapes before storing personal memory (`R70-094`).
#[must_use]
pub fn detect_secret(text: &str) -> Option<&'static str> {
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return Some("PEM private key");
    }
    let prefixes: &[(&str, usize, &str)] = &[
        ("sk-ant-", 16, "Anthropic API key"),
        ("sk-proj-", 16, "OpenAI project API key"),
        ("sk-", 20, "API secret key"),
        ("sk_live_", 12, "live secret key"),
        ("sk_test_", 12, "test secret key"),
        ("rk_live_", 12, "restricted live key"),
        ("ghp_", 16, "GitHub personal access token"),
        ("gho_", 16, "GitHub OAuth token"),
        ("ghu_", 16, "GitHub user token"),
        ("ghs_", 16, "GitHub server token"),
        ("ghr_", 16, "GitHub refresh token"),
        ("github_pat_", 16, "GitHub fine-grained token"),
        ("glpat-", 16, "GitLab personal access token"),
        ("xoxb-", 16, "Slack bot token"),
        ("xoxp-", 16, "Slack user token"),
        ("xoxa-", 16, "Slack app token"),
        ("xoxs-", 16, "Slack session token"),
        ("AIza", 24, "Google API key"),
        ("cfut_", 16, "Cloudflare token"),
        ("rzp_live_", 12, "Razorpay live key"),
    ];
    for &(prefix, min_len, label) in prefixes {
        if let Some(pos) = text.find(prefix) {
            let tail = &text[pos..];
            let tok_len = tail
                .bytes()
                .take_while(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/')
                })
                .count();
            if tok_len >= min_len {
                return Some(label);
            }
        }
    }
    for word in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';')) {
        if (word.starts_with("AKIA") || word.starts_with("ASIA"))
            && word.len() == 20
            && word[4..]
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Some("AWS access key ID");
        }
        if word.starts_with("eyJ") {
            let parts: Vec<&str> = word.split('.').collect();
            if parts.len() == 3 && parts.iter().all(|p| p.len() >= 6) {
                return Some("JWT token");
            }
        }
        if let Some(idx) = word.find("://") {
            let after = &word[idx + 3..];
            let auth = after.split('/').next().unwrap_or("");
            if let Some((userinfo, host)) = auth.rsplit_once('@') {
                if !host.is_empty() && userinfo.contains(':') {
                    return Some("URL with embedded credentials");
                }
            }
        }
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["bearer ", "basic "] {
        if let Some(pos) = lower.find(marker) {
            let rest = text[pos + marker.len()..].trim_start();
            let tok_len = rest
                .bytes()
                .take_while(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
                })
                .count();
            if tok_len >= 16 {
                return Some("HTTP authorization credential");
            }
        }
    }
    for line in text.lines() {
        for sep in ['=', ':'] {
            if let Some((lhs, rhs)) = line.split_once(sep) {
                let key = lhs.trim().to_ascii_uppercase();
                let val = rhs.trim().trim_matches(|c| matches!(c, '"' | '\''));
                let sensitive = [
                    "SECRET",
                    "TOKEN",
                    "PASSWORD",
                    "PASSWD",
                    "API_KEY",
                    "APIKEY",
                    "PRIVATE_KEY",
                    "ACCESS_KEY",
                ]
                .iter()
                .any(|kw| key.contains(kw));
                if sensitive && val.len() >= 8 && !val.starts_with('<') && !val.contains(' ') {
                    return Some("inline credential assignment");
                }
            }
        }
    }
    None
}

fn atomic_write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    ensure_not_symlink(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| format!("memory path `{}` has no parent directory", path.display()))?;
    ensure_private_dir(parent)?;
    let nonce = random_hex_nonce()?;
    let tmp_path = parent.join(format!(".memory.{}.{nonce}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    apply_unix_nofollow(&mut opts);
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("cannot create temp memory file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                format!("cannot set private permissions on temp memory file: {e}")
            })?;
    }
    if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed writing memory file: {err}"));
    }
    drop(file);
    ensure_not_symlink(path)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed replacing memory file: {err}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

impl MemoryStore {
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    #[must_use]
    pub fn file_path(&self) -> PathBuf {
        self.dir.join(MEMORY_FILE_NAME)
    }

    fn load_all_with_bytes(&self) -> Result<(Vec<MemoryEntry>, u64), String> {
        let path = self.file_path();
        let file = match open_regular_nofollow(&path) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), 0)),
            Err(err) => {
                return Err(format!("cannot safely open `{}`: {err}", path.display()));
            }
        };
        let mut raw = Vec::new();
        file.take(MAX_STORE_BYTES.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| format!("failed reading `{}`: {e}", path.display()))?;
        let byte_len = raw.len() as u64;
        if byte_len > MAX_STORE_BYTES {
            return Err(format!(
                "memory store `{}` exceeds {MAX_STORE_BYTES} byte limit",
                path.display()
            ));
        }
        let text = String::from_utf8(raw)
            .map_err(|e| format!("memory store `{}` is not valid UTF-8: {e}", path.display()))?;
        let mut out = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: MemoryEntry = serde_json::from_str(trimmed)
                .map_err(|e| format!("corrupt memory entry at line {}: {e}", idx + 1))?;
            out.push(entry);
        }
        Ok((out, byte_len))
    }

    fn load_all(&self) -> Result<Vec<MemoryEntry>, String> {
        self.load_all_with_bytes().map(|(entries, _)| entries)
    }

    fn save_all(&self, entries: &[MemoryEntry]) -> Result<(), String> {
        let mut buf = Vec::new();
        for entry in entries {
            let mut line = serde_json::to_vec(entry)
                .map_err(|e| format!("failed encoding memory entry: {e}"))?;
            line.push(b'\n');
            buf.extend_from_slice(&line);
        }
        if buf.len() as u64 > MAX_STORE_BYTES {
            return Err(format!("memory store would exceed {MAX_STORE_BYTES} bytes"));
        }
        atomic_write_private(&self.file_path(), &buf)
    }

    pub fn remember(&self, content: &str, tags: Vec<String>) -> Result<MemoryEntry, String> {
        let clean = content.trim();
        if clean.is_empty() {
            return Err("memory content cannot be empty".to_owned());
        }
        if clean.len() > MAX_ENTRY_BYTES {
            return Err(format!("memory entry exceeds {MAX_ENTRY_BYTES} byte limit"));
        }
        if let Some(kind) = detect_secret(clean) {
            return Err(format!(
                "memory write refused by secret-leak guard: detected {kind}"
            ));
        }
        for tag in &tags {
            if let Some(kind) = detect_secret(tag) {
                return Err(format!(
                    "memory tag refused by secret-leak guard: detected {kind}"
                ));
            }
        }
        let _lock = acquire_memory_lock(&self.dir)?;
        let mut entries = self.load_all()?;
        let timestamp_unix = unix_now();
        let clean_tags: Vec<String> = tags
            .into_iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .take(16)
            .collect();
        let digest = hex::encode(Sha256::digest(clean.as_bytes()));
        let seq = entries.len() + 1;
        let short_hash: String = digest.chars().take(8).collect();
        let id = format!("m-{timestamp_unix}-{seq}-{short_hash}");
        let entry = MemoryEntry {
            id,
            timestamp_unix,
            tags: clean_tags,
            content: clean.to_owned(),
            sha256: digest,
        };
        entries.push(entry.clone());
        self.save_all(&entries)?;
        Ok(entry)
    }

    /// Returns up to `limit` entries ordered newest first.
    pub fn list(&self, limit: usize) -> Result<Vec<MemoryEntry>, String> {
        let mut entries = self.load_all()?;
        entries.reverse();
        entries.truncate(limit);
        Ok(entries)
    }

    /// Ranks entries by case-insensitive query token overlap across content and tags.
    pub fn recall(&self, query: &str, limit: usize) -> Result<Vec<MemoryEntry>, String> {
        let q_tokens = tokenize(query);
        if q_tokens.is_empty() {
            return self.list(limit);
        }
        let entries = self.load_all()?;
        let mut scored: Vec<(usize, u64, usize, MemoryEntry)> = Vec::new();
        for (idx, entry) in entries.into_iter().enumerate() {
            let mut hay = entry.content.clone();
            for tag in &entry.tags {
                hay.push(' ');
                hay.push_str(tag);
            }
            let lower = hay.to_ascii_lowercase();
            let mut score = 0usize;
            for tok in &q_tokens {
                score += lower.matches(tok.as_str()).count();
            }
            if score > 0 {
                scored.push((score, entry.timestamp_unix, idx, entry));
            }
        }
        scored.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
        });
        scored.truncate(limit);
        Ok(scored.into_iter().map(|(_, _, _, e)| e).collect())
    }

    pub fn forget(&self, id: &str) -> Result<bool, String> {
        let _lock = acquire_memory_lock(&self.dir)?;
        let mut entries = self.load_all()?;
        let before = entries.len();
        entries.retain(|e| e.id != id);
        if entries.len() == before {
            return Ok(false);
        }
        self.save_all(&entries)?;
        Ok(true)
    }

    pub fn stats(&self) -> Result<MemoryStats, String> {
        let path = self.file_path();
        let (entries, bytes) = self.load_all_with_bytes()?;
        Ok(MemoryStats {
            path: path.display().to_string(),
            entries: entries.len(),
            bytes,
        })
    }
}
