// SPDX-License-Identifier: Apache-2.0
//! Local-first JSONL personal memory store (`<state_dir>/memory.jsonl`).
//!
//! Writes atomically via temp file + rename, refuses symlinked store files,
//! enforces mode `0600` on Unix, and caps both entry size and total store size.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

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

fn ensure_not_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "refusing to access symlinked memory file `{}`",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cannot stat `{}`: {err}", path.display())),
    }
}

fn tokenize(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| part.len() >= 2)
        .collect()
}

fn atomic_write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    ensure_not_symlink(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| format!("memory path `{}` has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("cannot create state directory `{}`: {e}", parent.display()))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_path = parent.join(format!(".memory.{}.{}.tmp", std::process::id(), nanos));
    let mut file =
        File::create(&tmp_path).map_err(|e| format!("cannot create temp memory file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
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

    fn load_all(&self) -> Result<Vec<MemoryEntry>, String> {
        let path = self.file_path();
        ensure_not_symlink(&path)?;
        if !path.exists() {
            return Ok(Vec::new());
        }
        let meta =
            fs::metadata(&path).map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
        if meta.len() > MAX_STORE_BYTES {
            return Err(format!(
                "memory store `{}` exceeds {MAX_STORE_BYTES} byte limit",
                path.display()
            ));
        }
        let file =
            File::open(&path).map_err(|e| format!("cannot open `{}`: {e}", path.display()))?;
        let reader = BufReader::new(file);
        let mut out = Vec::new();
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res.map_err(|e| format!("failed reading line {}: {e}", idx + 1))?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: MemoryEntry = serde_json::from_str(trimmed)
                .map_err(|e| format!("corrupt memory entry at line {}: {e}", idx + 1))?;
            out.push(entry);
        }
        Ok(out)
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
        ensure_not_symlink(&path)?;
        if !path.exists() {
            return Ok(MemoryStats {
                path: path.display().to_string(),
                entries: 0,
                bytes: 0,
            });
        }
        let meta =
            fs::metadata(&path).map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
        let entries = self.load_all()?.len();
        Ok(MemoryStats {
            path: path.display().to_string(),
            entries,
            bytes: meta.len(),
        })
    }
}
