//! Minimal generated-key tracking: a tiny registry storing only each
//! key's name and private-key path, so `ciphernest keygen list` can show
//! every key CipherNest generated — including keys saved to custom
//! paths outside the default keys directory. No secrets are stored.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRegistryEntry {
    pub name: String,
    pub path: String,
}

/// Display name for a private key file: `ciphernest_rsa_key` is the
/// `default` key, `<name>_rsa_key` is `<name>`, anything else keeps its
/// full file stem (custom `-k` file paths).
pub fn key_name_for_path(path: &Path) -> String {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    if stem == "ciphernest_rsa_key" {
        return "default".to_string();
    }
    match stem.strip_suffix("_rsa_key") {
        Some(name) => name.to_string(),
        None => stem,
    }
}

/// Registry file location: always in the default keys directory,
/// regardless of where an individual key was generated to.
pub fn registry_path() -> PathBuf {
    crate::default_key_path_buf()
        .parent()
        .map(|p| p.join("keys_registry.json"))
        .unwrap_or_else(|| PathBuf::from("keys_registry.json"))
}

pub fn load_registry(path: &Path) -> Vec<KeyRegistryEntry> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

pub fn save_registry(path: &Path, entries: &[KeyRegistryEntry]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(entries)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Record (or update, by path) a generated key in the registry.
pub fn record_key(registry_file: &Path, name: &str, private_key_path: &Path) -> Result<()> {
    let path_str = private_key_path.to_string_lossy().to_string();
    let mut entries = load_registry(registry_file);
    if let Some(existing) = entries.iter_mut().find(|e| e.path == path_str) {
        existing.name = name.to_string();
    } else {
        entries.push(KeyRegistryEntry {
            name: name.to_string(),
            path: path_str,
        });
    }
    save_registry(registry_file, &entries)
}

/// `*_rsa_key` private key files directly inside `dir`.
pub fn discover_keys(dir: &Path) -> Vec<KeyRegistryEntry> {
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<KeyRegistryEntry> = read_dir
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .map(|n| n.to_string_lossy().ends_with("_rsa_key"))
                    .unwrap_or(false)
        })
        .map(|p| KeyRegistryEntry {
            name: key_name_for_path(&p),
            path: p.to_string_lossy().to_string(),
        })
        .collect();
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Registry entries first, then discovered keys not already present
/// (deduped by path). Existing paths keep their registry name.
pub fn merge_entries(
    registry: Vec<KeyRegistryEntry>,
    discovered: Vec<KeyRegistryEntry>,
) -> Vec<KeyRegistryEntry> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for entry in registry.into_iter().chain(discovered) {
        if seen.insert(entry.path.clone()) {
            out.push(entry);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ciphernest-keyreg-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn key_name_derivation() {
        assert_eq!(key_name_for_path(Path::new("ciphernest_rsa_key")), "default");
        assert_eq!(key_name_for_path(Path::new("/x/test_rsa_key")), "test");
        assert_eq!(key_name_for_path(Path::new("/x/mykey")), "mykey");
    }

    #[test]
    fn registry_roundtrip_and_upsert() {
        let dir = temp_dir("roundtrip");
        let file = dir.join("keys_registry.json");
        record_key(&file, "default", Path::new("/keys/ciphernest_rsa_key")).unwrap();
        record_key(&file, "test", Path::new("/keys/test_rsa_key")).unwrap();
        record_key(&file, "renamed", Path::new("/keys/test_rsa_key")).unwrap();
        let entries = load_registry(&file);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].name, "renamed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discover_and_merge() {
        let dir = temp_dir("discover");
        std::fs::write(dir.join("ciphernest_rsa_key"), b"x").unwrap();
        std::fs::write(dir.join("ciphernest_rsa_key.pub"), b"x").unwrap();
        std::fs::write(dir.join("other_rsa_key"), b"x").unwrap();
        std::fs::write(dir.join("notes.txt"), b"x").unwrap();
        let discovered = discover_keys(&dir);
        assert_eq!(discovered.len(), 2);
        let merged = merge_entries(
            vec![KeyRegistryEntry {
                name: "custom".to_string(),
                path: dir.join("ciphernest_rsa_key").to_string_lossy().to_string(),
            }],
            discovered,
        );
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].name, "custom");
        assert_eq!(merged[1].name, "other");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
