use crate::crypto::hybrid::is_xyris_file;
use crate::error::{Result, XyrisError};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub path: PathBuf,
    pub relative_path: PathBuf,
    pub size: u64,
    pub is_encrypted: bool,
}

pub fn scan_directory(root: &Path, follow_symlinks: bool) -> Result<Vec<FileEntry>> {
    let root = fs::canonicalize(root)?;
    let mut entries = Vec::new();
    scan_dir_recursive(&root, &root, &mut entries, follow_symlinks)?;
    Ok(entries)
}

fn scan_dir_recursive(
    root: &Path,
    current: &Path,
    entries: &mut Vec<FileEntry>,
    follow_symlinks: bool,
) -> Result<()> {
    let read_dir = fs::read_dir(current)?;

    for entry in read_dir {
        let entry = entry?;
        let path = entry.path();
        
        // Skip hidden files and directories (starting with .)
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name.starts_with('.') {
                continue;
            }
        }
        
        let file_type = entry.file_type()?;

        if file_type.is_symlink() && !follow_symlinks {
            continue;
        }

        if file_type.is_dir() {
            scan_dir_recursive(root, &path, entries, follow_symlinks)?;
        } else if file_type.is_file() {
            let relative = path.strip_prefix(root)
                .map_err(|_| XyrisError::InvalidFormat("Path prefix mismatch".into()))?
                .to_path_buf();

            let metadata = entry.metadata()?;
            let is_encrypted = is_xyris_file(&path);

            entries.push(FileEntry {
                path,
                relative_path: relative,
                size: metadata.len(),
                is_encrypted,
            });
        }
    }

    Ok(())
}

pub fn filter_encryptable(entries: &[FileEntry]) -> Vec<FileEntry> {
    entries
        .iter()
        .filter(|e| !e.is_encrypted)
        .cloned()
        .collect()
}

pub fn filter_decryptable(entries: &[FileEntry]) -> Vec<FileEntry> {
    entries
        .iter()
        .filter(|e| e.is_encrypted)
        .cloned()
        .collect()
}