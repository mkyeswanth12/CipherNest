use crate::crypto::hybrid::{decrypt_file_streaming, encrypt_file_streaming};
use crate::crypto::keys::{PrivateKey, PublicKey};
use crate::db::metadata::{compute_fingerprint, Database};
use crate::error::Result;
use crate::fs::scanner::{filter_decryptable, filter_encryptable, scan_directory};
use crate::session::Session;
use std::collections::HashMap;
use std::os::raw::{c_char, c_void};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

type CProgressCallback =
    extern "C" fn(ctx: *mut c_void, current: u64, total: u64, path: *const c_char);

pub struct OperationResult {
    pub total_files: usize,
    pub processed_files: usize,
    pub failed_files: Vec<(PathBuf, String)>,
    pub bytes_processed: u64,
}

impl Default for OperationResult {
    fn default() -> Self {
        Self {
            total_files: 0,
            processed_files: 0,
            failed_files: Vec::new(),
            bytes_processed: 0,
        }
    }
}

const NEW_EXT: &str = ".ciphernest";
const OLD_EXT: &str = ".xyris";
const NEW_MAP: &str = ".ciphernest_map";
const OLD_MAP: &str = ".xyris_map";

/// Normalize a user-supplied extension to ".ext" form (leading dot).
/// Hex SHA-256 of a file's contents, streamed (constant memory).
fn hash_file_sha256(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn normalize_ext(ext: &str) -> String {
    let trimmed = ext.trim().trim_start_matches('.');
    format!(".{}", trimmed)
}

fn hash_filename(filename: &str, ext: &str) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    filename.hash(&mut hasher);
    format!("{:x}{}", hasher.finish(), ext)
}

/// Hash every component of a relative path (directory names and filename),
/// preserving the directory structure. `ext` includes the leading dot.
fn hash_rel_path(rel_path: &Path, ext: &str) -> PathBuf {
    let mut hashed = PathBuf::new();
    for component in rel_path.components() {
        hashed.push(hash_filename(&component.as_os_str().to_string_lossy(), ext));
    }
    hashed
}

/// True if every component is a normal path component. Restored paths from
/// the DB/legacy maps must never escape the destination directory.
fn is_safe_rel_path(path: &Path) -> bool {
    use std::path::Component;
    !path.as_os_str().is_empty() && path.components().all(|c| matches!(c, Component::Normal(_)))
}

/// Strip the encrypted extension from every component of a hashed relative path.
/// Tries the chosen extension first, then the known defaults.
fn unhash_rel_path(rel_path: &Path, ext: &str) -> PathBuf {
    let mut plain = PathBuf::new();
    for component in rel_path.components() {
        let name = component.as_os_str().to_string_lossy();
        let stripped = name
            .strip_suffix(ext)
            .or_else(|| name.strip_suffix(NEW_EXT))
            .or_else(|| name.strip_suffix(OLD_EXT))
            .unwrap_or(&name);
        plain.push(stripped);
    }
    plain
}

/// Remove the given relative directories under `root`, deepest first.
/// `remove_dir` only succeeds when a directory is empty, so directories
/// that still hold files (e.g. hashed mirrors) are never deleted.
fn remove_dirs_deepest_first(root: &Path, rel_dirs: &[PathBuf]) {
    let mut sorted: Vec<&PathBuf> = rel_dirs.iter().collect();
    sorted.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for rel in sorted {
        std::fs::remove_dir(root.join(rel)).ok();
    }
}

/// Remove empty directories under `root`, deepest first (hashed dirs left
/// behind after decryption). Non-empty directories are left untouched.
fn remove_empty_dirs(root: &Path) {
    let mut dirs = Vec::new();
    fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    collect(&path, out);
                    out.push(path);
                }
            }
        }
    }
    collect(root, &mut dirs);
    for dir in dirs {
        std::fs::remove_dir(&dir).ok();
    }
}

fn read_rename_map(src: &Path) -> HashMap<String, String> {
    for name in [NEW_MAP, OLD_MAP] {
        let map_path = src.join(name);
        if map_path.exists() {
            let json = std::fs::read_to_string(&map_path).unwrap_or_default();
            return serde_json::from_str(&json).unwrap_or_default();
        }
    }
    HashMap::new()
}

fn remove_rename_maps(src: &Path) {
    for name in [NEW_MAP, OLD_MAP] {
        let map_path = src.join(name);
        if map_path.exists() {
            std::fs::remove_file(&map_path).ok();
        }
    }
}

fn encrypt_folder_impl(
    public_key: &PublicKey,
    fingerprint: &str,
    database: &Arc<Database>,
    src: &Path,
    dst: &Path,
    ext: &str,
    cb: Option<CProgressCallback>,
    cb_ctx: *mut c_void,
    cancel: Arc<AtomicBool>,
) -> Result<OperationResult> {
    let ext = normalize_ext(ext);
    // Create destination directory if it doesn't exist
    std::fs::create_dir_all(dst)?;

    let (entries, dirs) = scan_directory(src, false)?;
    let encryptable = filter_encryptable(&entries);
    let mut result = OperationResult {
        total_files: encryptable.len(),
        ..Default::default()
    };

    // Create vault record
    let vault_id = database.create_vault(fingerprint, &dst.to_string_lossy(), "encrypting")?;

    // Create root node for the vault
    let root_node_id = database.create_node(
        vault_id,
        None,
        "dir",
        &dst.file_name().unwrap().to_string_lossy(),
    )?;

    // Mirror every directory (including empty ones) as a hashed directory,
    // so empty folders survive encryption instead of being dropped.
    for dir_rel in &dirs {
        std::fs::create_dir_all(dst.join(hash_rel_path(dir_rel, &ext)))?;
        database.get_or_create_node_path(vault_id, Some(root_node_id), dir_rel, "dir")?;
    }

    for entry in encryptable {
        if cancel.load(Ordering::Relaxed) {
            break;
        }

        let src_path = &entry.path;
        let rel_path = &entry.relative_path;
        // Hash every component (directories + filename), preserving structure
        let hashed_rel_path = hash_rel_path(rel_path, &ext);
        let dst_path = dst.join(&hashed_rel_path);
        if let Some(parent) = dst_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut file_progress = |current: u64, total: u64| {
            if let Some(cb) = cb {
                let c_path = std::ffi::CString::new(src_path.to_string_lossy().as_bytes()).unwrap();
                cb(cb_ctx, current, total, c_path.as_ptr());
            }
        };

        match encrypt_file_streaming(src_path, &dst_path, public_key, &mut file_progress) {
            Ok(_) => {
                // Commit the DB record BEFORE deleting the original. If
                // recording fails, delete the orphan ciphertext and report
                // failure — never delete the only plaintext copy.
                let plain_sha256 = hash_file_sha256(src_path).ok();
                let rel_path_str = rel_path.to_string_lossy().to_string();
                let hashed_rel_str = hashed_rel_path.to_string_lossy().to_string();
                let record_result = database
                    .get_or_create_node_path(vault_id, Some(root_node_id), rel_path, "file")
                    .and_then(|node_id| {
                        database.record_encrypted_file_v2(
                            node_id,
                            vault_id,
                            &hashed_rel_str,
                            &rel_path_str,
                            entry.size,
                            "encrypted",
                            fingerprint,
                            plain_sha256.as_deref(),
                        )
                    });
                match record_result {
                    Ok(()) => {
                        if let Err(e) = std::fs::remove_file(src_path) {
                            eprintln!(
                                "WARNING: Failed to delete original file {:?}: {}",
                                src_path, e
                            );
                        }
                        result.processed_files += 1;
                        result.bytes_processed += entry.size;
                    }
                    Err(e) => {
                        std::fs::remove_file(&dst_path).ok();
                        eprintln!("ERROR recording {:?} in DB: {}", src_path, e);
                        result.failed_files.push((
                            src_path.to_path_buf(),
                            format!("database record failed: {}", e),
                        ));
                    }
                }
            }
            Err(e) => {
                eprintln!("ERROR encrypting {:?}: {}", src_path, e);
                result
                    .failed_files
                    .push((src_path.to_path_buf(), e.to_string()));
            }
        }
    }

    // Remove only the original directories (deepest first). Each now has a
    // hashed mirror on disk, so removing the empty original loses nothing;
    // hashed mirror dirs (different names) are never touched by this.
    remove_dirs_deepest_first(src, &dirs);

    // No plaintext rename map file: original-name mappings live only in
    // the SQLCipher database. Remove any stale map left by older versions.
    remove_rename_maps(dst);

    // Update vault status to complete
    database.update_vault(vault_id, "complete", Some(now()))?;

    Ok(result)
}

pub fn encrypt_folder(
    session: &Session,
    src: &Path,
    dst: &Path,
    cb: Option<CProgressCallback>,
    cb_ctx: *mut c_void,
    cancel: Arc<AtomicBool>,
) -> Result<OperationResult> {
    let public_key = session.public_key()?;
    let fingerprint = session
        .key_fingerprint()
        .ok_or(crate::error::XyrisError::NotInitialized)?;
    let database = session
        .database()
        .ok_or(crate::error::XyrisError::NotInitialized)?;
    encrypt_folder_impl(
        &public_key,
        &fingerprint,
        &database,
        src,
        dst,
        NEW_EXT,
        cb,
        cb_ctx,
        cancel,
    )
}

fn decrypt_folder_impl(
    private_key: &PrivateKey,
    fingerprint: &str,
    database: &Arc<Database>,
    src: &Path,
    dst: &Path,
    ext: &str,
    cb: Option<CProgressCallback>,
    cb_ctx: *mut c_void,
    cancel: Arc<AtomicBool>,
) -> Result<OperationResult> {
    let ext = normalize_ext(ext);
    // Create destination directory if it doesn't exist
    std::fs::create_dir_all(dst)?;

    let rename_map = read_rename_map(src);

    let (entries, hashed_dirs) = scan_directory(src, false)?;
    let decryptable = filter_decryptable(&entries);

    let mut result = OperationResult {
        total_files: decryptable.len(),
        ..Default::default()
    };

    // Create vault record for decryption.
    // NOTE: vaults.status CHECK only allows ('encrypting','complete','failed','decrypted'),
    // so start as "encrypting" and update to "decrypted" on completion below.
    let vault_id = database.create_vault(fingerprint, &src.to_string_lossy(), "encrypting")?;
    let root_node_id = database.create_node(
        vault_id,
        None,
        "dir",
        &dst.file_name().unwrap().to_string_lossy(),
    )?;

    // Restore every directory (including empty ones) under its original
    // name. Resolution is extension-agnostic: components are mapped from
    // DB file records (stored <-> original paths zipped) and from DB dir
    // node names matched by hash stem, so decrypting with a different
    // --extension than encrypting cannot leave hashed folders behind.
    let mut dir_name_map: HashMap<String, String> = HashMap::new();
    let mut dir_stem_map: HashMap<String, String> = HashMap::new();
    for (stored_rel, original_rel) in database.get_encrypted_name_map(fingerprint)? {
        for (stored_comp, original_comp) in stored_rel.split('/').zip(original_rel.split('/')) {
            dir_name_map
                .entry(stored_comp.to_string())
                .or_insert_with(|| original_comp.to_string());
            let stem = stored_comp
                .rsplit_once('.')
                .map(|(s, _)| s)
                .unwrap_or(stored_comp);
            dir_stem_map
                .entry(stem.to_string())
                .or_insert_with(|| original_comp.to_string());
        }
    }
    for name in database.get_all_dir_names(fingerprint)? {
        for cand_ext in [&ext, NEW_EXT, OLD_EXT] {
            dir_name_map
                .entry(hash_filename(&name, cand_ext))
                .or_insert_with(|| name.clone());
        }
        dir_stem_map.entry(hash_filename(&name, "")).or_insert(name);
    }
    let resolve_component = |comp: &str| -> String {
        if let Some(orig) = dir_name_map.get(comp) {
            return orig.clone();
        }
        let stem = comp.rsplit_once('.').map(|(s, _)| s).unwrap_or(comp);
        if let Some(orig) = dir_stem_map.get(stem) {
            return orig.clone();
        }
        unhash_rel_path(Path::new(comp), &ext)
            .to_string_lossy()
            .to_string()
    };
    // Hashed dirs that resolved to a different original name get cleaned up
    // after decryption. Dirs added by the user after encryption resolve to
    // themselves and are never removed.
    let mut restored_hashed_dirs: Vec<PathBuf> = Vec::new();
    for hashed_dir in &hashed_dirs {
        let original_dir: PathBuf = hashed_dir
            .components()
            .map(|c| resolve_component(&c.as_os_str().to_string_lossy()))
            .collect();
        std::fs::create_dir_all(dst.join(&original_dir))?;
        database.get_or_create_node_path(vault_id, Some(root_node_id), &original_dir, "dir")?;
        if original_dir != *hashed_dir {
            restored_hashed_dirs.push(hashed_dir.clone());
        }
    }

    for entry in decryptable {
        if cancel.load(Ordering::Relaxed) {
            break;
        }

        let src_path = &entry.path;
        let rel_path = &entry.relative_path;
        let file_name = rel_path.file_name().unwrap().to_string_lossy().to_string();
        let rel_str = rel_path.to_string_lossy().to_string();

        // Recover the original relative path from the database first
        // (stored_name = full hashed relative path). Legacy plaintext map
        // files and extension-stripping are only fallbacks for folders
        // encrypted by older versions.
        let (original_rel_path, expected_plain_sha256) =
            match database.get_latest_encrypted_file_by_stored_name(fingerprint, &rel_str)? {
                Some(rec) => (PathBuf::from(rec.stored_rel_path), rec.plain_sha256.clone()),
                None => match database
                    .get_latest_encrypted_file_by_stored_basename(fingerprint, &file_name)?
                {
                    // File was moved to a different folder: keep it in its
                    // current (unhashed) parent, restore original basename.
                    Some(rec) => {
                        let expected = rec.plain_sha256.clone();
                        let original_basename = Path::new(&rec.stored_rel_path)
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| file_name.clone());
                        let current_parent: PathBuf = rel_path
                            .parent()
                            .map(|p| {
                                p.components()
                                    .map(|c| resolve_component(&c.as_os_str().to_string_lossy()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        (current_parent.join(original_basename), expected)
                    }
                    None => (
                        rename_map
                            .get(&rel_str)
                            .or_else(|| rename_map.get(&file_name))
                            .map(PathBuf::from)
                            .unwrap_or_else(|| unhash_rel_path(rel_path, &ext)),
                        None,
                    ),
                },
            };

        if !is_safe_rel_path(&original_rel_path) {
            eprintln!(
                "ERROR: unsafe restored path {:?} for {:?}",
                original_rel_path, src_path
            );
            result.failed_files.push((
                src_path.to_path_buf(),
                format!("unsafe restored path: {}", original_rel_path.display()),
            ));
            continue;
        }

        let dst_path = dst.join(&original_rel_path);
        if let Some(parent) = dst_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Atomic decrypt: write to a temp sibling, verify, then rename.
        // Failures never leave partial plaintext at the destination and
        // never clobber an existing destination file.
        let tmp_path = dst_path.with_file_name(format!(".{}.tmp{}", file_name, std::process::id()));

        let mut file_progress = |current: u64, total: u64| {
            if let Some(cb) = cb {
                let c_path = std::ffi::CString::new(src_path.to_string_lossy().as_bytes()).unwrap();
                cb(cb_ctx, current, total, c_path.as_ptr());
            }
        };

        match decrypt_file_streaming(src_path, &tmp_path, private_key, &mut file_progress) {
            Ok(_) => {
                let computed_hash = hash_file_sha256(&tmp_path).ok();
                let hash_ok = match (&expected_plain_sha256, &computed_hash) {
                    (Some(expected), Some(computed)) => expected == computed,
                    _ => true, // legacy record without hash: GCM tags already verified
                };
                if !hash_ok {
                    std::fs::remove_file(&tmp_path).ok();
                    result.failed_files.push((
                        src_path.to_path_buf(),
                        "plaintext SHA-256 mismatch (truncated or corrupt)".into(),
                    ));
                    continue;
                }
                // Never clobber an existing destination (incl. broken
                // symlinks): rename would silently replace it on Unix.
                if std::fs::symlink_metadata(&dst_path).is_ok() {
                    std::fs::remove_file(&tmp_path).ok();
                    result
                        .failed_files
                        .push((src_path.to_path_buf(), "destination already exists".into()));
                    continue;
                }
                if let Err(e) = std::fs::rename(&tmp_path, &dst_path) {
                    std::fs::remove_file(&tmp_path).ok();
                    result.failed_files.push((
                        src_path.to_path_buf(),
                        format!("rename into place failed: {}", e),
                    ));
                    continue;
                }
                let _ = fsync_parent_dir(&dst_path);

                // Record in database - update state to decrypted BEFORE
                // deleting the encrypted source (mirrors encrypt ordering:
                // durable metadata precedes source deletion).
                let node_id = database.get_or_create_node_path(
                    vault_id,
                    Some(root_node_id),
                    &original_rel_path,
                    "file",
                )?;
                let rel_path_str = rel_path.to_string_lossy().to_string();
                database.record_encrypted_file_v2(
                    node_id,
                    vault_id,
                    &rel_path_str,
                    &rel_path_str,
                    entry.size,
                    "decrypted",
                    fingerprint,
                    computed_hash.as_deref(),
                )?;
                if let Err(e) = std::fs::remove_file(src_path) {
                    eprintln!(
                        "WARNING: Failed to delete encrypted file {:?}: {}",
                        src_path, e
                    );
                }

                result.processed_files += 1;
                result.bytes_processed += entry.size;
            }
            Err(e) => {
                std::fs::remove_file(&tmp_path).ok();
                result
                    .failed_files
                    .push((src_path.to_path_buf(), e.to_string()));
            }
        }
    }

    if result.failed_files.is_empty() {
        remove_rename_maps(src);
    }
    // Clean up only the hashed directories that were restored above
    // (deepest first); each has been restored under its original name, so
    // removing the now-empty hashed dir loses nothing. Directories added
    // after encryption resolve to themselves and are never touched.
    remove_dirs_deepest_first(src, &restored_hashed_dirs);

    // Update vault status to complete
    database.update_vault(vault_id, "decrypted", Some(now()))?;

    Ok(result)
}

pub fn decrypt_folder(
    session: &Session,
    src: &Path,
    dst: &Path,
    cb: Option<CProgressCallback>,
    cb_ctx: *mut c_void,
    cancel: Arc<AtomicBool>,
) -> Result<OperationResult> {
    let private_key = session.private_key()?;
    let fingerprint = session
        .key_fingerprint()
        .ok_or(crate::error::XyrisError::NotInitialized)?;
    let database = session
        .database()
        .ok_or(crate::error::XyrisError::NotInitialized)?;
    decrypt_folder_impl(
        &private_key,
        &fingerprint,
        &database,
        src,
        dst,
        NEW_EXT,
        cb,
        cb_ctx,
        cancel,
    )
}

/// Record a single-file encrypt/decrypt in the session DB (if unlocked with
/// a database). Best-effort: failures are logged, never fail the operation.
fn record_single_operation(
    fingerprint: &str,
    database: &Database,
    vault_root: &Path,
    stored_name: &str,
    original_name: &str,
    size: u64,
    state: &str,
    plain_sha256: Option<&str>,
) {
    let result = (|| -> Result<()> {
        let vault_id =
            database.create_vault(fingerprint, &vault_root.to_string_lossy(), "encrypting")?;
        let root_name = vault_root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let root_node_id = database.create_node(vault_id, None, "dir", &root_name)?;
        let node_id = database.get_or_create_node_path(
            vault_id,
            Some(root_node_id),
            Path::new(original_name),
            "file",
        )?;
        database.record_encrypted_file_v2(
            node_id,
            vault_id,
            stored_name,
            original_name,
            size,
            state,
            fingerprint,
            plain_sha256,
        )?;
        let final_status = if state == "encrypted" {
            "complete"
        } else {
            "decrypted"
        };
        database.update_vault(vault_id, final_status, Some(now()))?;
        Ok(())
    })();
    if let Err(e) = result {
        eprintln!(
            "WARNING: failed to record single-file operation in DB: {}",
            e
        );
    }
}

pub fn encrypt_single(
    session: &Session,
    src: &Path,
    dst: &Path,
    cb: Option<CProgressCallback>,
    cb_ctx: *mut c_void,
) -> Result<()> {
    let public_key = session.public_key()?;
    let size = std::fs::metadata(src).map(|m| m.len()).unwrap_or(0);
    // Create parent directory if it doesn't exist
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut file_progress = |current: u64, total: u64| {
        if let Some(cb) = cb {
            let c_path = std::ffi::CString::new(src.to_string_lossy().as_bytes()).unwrap();
            cb(cb_ctx, current, total, c_path.as_ptr());
        }
    };
    let plain_sha256 = hash_file_sha256(src).ok();
    let result = encrypt_file_streaming(src, dst, &public_key, &mut file_progress);
    if result.is_ok() {
        if let (Some(fingerprint), Some(database)) = (session.key_fingerprint(), session.database())
        {
            let stored_name = dst
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let original_name = src
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let vault_root = dst.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            record_single_operation(
                &fingerprint,
                &database,
                &vault_root,
                &stored_name,
                &original_name,
                size,
                "encrypted",
                plain_sha256.as_deref(),
            );
        }
    }
    result
}

/// Rust-friendly single-file encryption with closure progress; records in DB.
pub fn encrypt_single_rust<F>(
    public_key: &PublicKey,
    fingerprint: &str,
    database: &Database,
    src: &Path,
    dst: &Path,
    mut progress: F,
) -> Result<()>
where
    F: FnMut(u64, u64, &Path),
{
    let size = std::fs::metadata(src).map(|m| m.len()).unwrap_or(0);
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let plain_sha256 = hash_file_sha256(src).ok();
    let src_owned = src.to_path_buf();
    let result = encrypt_file_streaming(src, dst, public_key, &mut |current: u64, total: u64| {
        progress(current, total, &src_owned);
    });
    if result.is_ok() {
        let stored_name = dst
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let original_name = src
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let vault_root = dst.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        record_single_operation(
            fingerprint,
            database,
            &vault_root,
            &stored_name,
            &original_name,
            size,
            "encrypted",
            plain_sha256.as_deref(),
        );
    }
    result
}

/// Decrypt to a temp sibling, verify plaintext SHA-256 (if an expected hash
/// is known), then atomically rename into place. On any failure the temp
/// file is removed and an existing destination is never clobbered.
/// Returns the computed plaintext SHA-256 (if readable).
fn decrypt_atomic<F>(
    src: &Path,
    dst: &Path,
    private_key: &PrivateKey,
    expected_plain_sha256: Option<&str>,
    progress: &mut F,
) -> Result<Option<String>>
where
    F: FnMut(u64, u64),
{
    let file_name = dst
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let tmp_path = dst.with_file_name(format!(".{}.tmp{}", file_name, std::process::id()));
    if let Err(e) = decrypt_file_streaming(src, &tmp_path, private_key, progress) {
        std::fs::remove_file(&tmp_path).ok();
        return Err(e);
    }
    let computed = hash_file_sha256(&tmp_path).ok();
    if let (Some(expected), Some(actual)) = (expected_plain_sha256, &computed) {
        if expected != actual {
            std::fs::remove_file(&tmp_path).ok();
            return Err(crate::error::XyrisError::Crypto(
                "plaintext SHA-256 mismatch (truncated or corrupt)".into(),
            ));
        }
    }
    if std::fs::symlink_metadata(dst).is_ok() {
        std::fs::remove_file(&tmp_path).ok();
        return Err(crate::error::XyrisError::Crypto(
            "destination already exists".into(),
        ));
    }
    if let Err(e) = std::fs::rename(&tmp_path, dst) {
        std::fs::remove_file(&tmp_path).ok();
        return Err(e.into());
    }
    let _ = fsync_parent_dir(dst);
    Ok(computed)
}

fn fsync_parent_dir(path: &Path) -> std::io::Result<()> {
    let parent: &Path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::File::open(parent)?.sync_all()
}

pub fn decrypt_single(
    session: &Session,
    src: &Path,
    dst: &Path,
    cb: Option<CProgressCallback>,
    cb_ctx: *mut c_void,
) -> Result<()> {
    let private_key = session.private_key()?;
    let size = std::fs::metadata(src).map(|m| m.len()).unwrap_or(0);
    // Create parent directory if it doesn't exist
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file_progress = |current: u64, total: u64| {
        if let Some(cb) = cb {
            let c_path = std::ffi::CString::new(src.to_string_lossy().as_bytes()).unwrap();
            cb(cb_ctx, current, total, c_path.as_ptr());
        }
    };
    let (fingerprint, database) = (session.key_fingerprint(), session.database());
    let expected_hash = match (&fingerprint, &database) {
        (Some(fp), Some(db)) => {
            let stored = src
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            db.get_latest_encrypted_file_by_stored_basename(fp, &stored)
                .ok()
                .flatten()
                .and_then(|rec| rec.plain_sha256)
        }
        _ => None,
    };
    let result = decrypt_atomic(
        src,
        dst,
        &private_key,
        expected_hash.as_deref(),
        &mut file_progress,
    );
    if let Ok(computed_hash) = &result {
        if let (Some(fp), Some(db)) = (&fingerprint, &database) {
            let stored_name = src
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let original_name = dst
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let vault_root = src.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            record_single_operation(
                fp,
                db,
                &vault_root,
                &stored_name,
                &original_name,
                size,
                "decrypted",
                computed_hash.as_deref(),
            );
        }
    }
    result.map(|_| ())
}

/// Rust-friendly single-file decryption with closure progress; records in DB.
pub fn decrypt_single_rust<F>(
    private_key: &PrivateKey,
    fingerprint: &str,
    database: &Database,
    src: &Path,
    dst: &Path,
    mut progress: F,
) -> Result<()>
where
    F: FnMut(u64, u64, &Path),
{
    let size = std::fs::metadata(src).map(|m| m.len()).unwrap_or(0);
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let stored_basename = src
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let expected_hash = database
        .get_latest_encrypted_file_by_stored_basename(fingerprint, &stored_basename)
        .ok()
        .flatten()
        .and_then(|rec| rec.plain_sha256);
    let src_owned = src.to_path_buf();
    let result = decrypt_atomic(
        src,
        dst,
        private_key,
        expected_hash.as_deref(),
        &mut |current: u64, total: u64| {
            progress(current, total, &src_owned);
        },
    );
    if let Ok(computed_hash) = &result {
        let stored_name = stored_basename.clone();
        let original_name = dst
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let vault_root = src.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        record_single_operation(
            fingerprint,
            database,
            &vault_root,
            &stored_name,
            &original_name,
            size,
            "decrypted",
            computed_hash.as_deref(),
        );
    }
    result.map(|_| ())
}

struct ProgressCallback {
    f: Box<dyn FnMut(u64, u64, &Path) + Send + 'static>,
}

extern "C" fn c_progress_wrapper(ctx: *mut c_void, current: u64, total: u64, path: *const c_char) {
    let path = unsafe { std::ffi::CStr::from_ptr(path).to_str().unwrap_or("") };
    let data = unsafe { &mut *(ctx as *mut ProgressCallback) };
    (data.f)(current, total, Path::new(path));
}

/// Rust-friendly folder encryption with closure-based progress callback.
/// Records vault/node/encrypted-file metadata in the session database
/// (must be the SQLCipher DB opened by `Session::unlock`, whose
/// `key_metadata` row satisfies the vault foreign key).
pub fn encrypt_folder_rust<F>(
    public_key: &PublicKey,
    fingerprint: &str,
    database: &Arc<Database>,
    src: &Path,
    dst: &Path,
    ext: &str,
    progress: F,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<OperationResult>
where
    F: FnMut(u64, u64, &Path) + Send + 'static,
{
    let cancel = cancel.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let progress_box = Box::new(ProgressCallback {
        f: Box::new(progress),
    });
    let progress_ptr = Box::into_raw(progress_box) as *mut c_void;

    let c_progress: Option<CProgressCallback> = Some(c_progress_wrapper);

    let result = encrypt_folder_impl(
        public_key,
        fingerprint,
        database,
        src,
        dst,
        ext,
        c_progress,
        progress_ptr,
        cancel,
    );

    let _ = unsafe { Box::from_raw(progress_ptr as *mut ProgressCallback) };
    result
}

/// Rust-friendly folder decryption with closure-based progress callback.
/// Records metadata in the session database (see `encrypt_folder_rust`).
pub fn decrypt_folder_rust<F>(
    private_key: &PrivateKey,
    fingerprint: &str,
    database: &Arc<Database>,
    src: &Path,
    dst: &Path,
    ext: &str,
    progress: F,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<OperationResult>
where
    F: FnMut(u64, u64, &Path) + Send + 'static,
{
    let cancel = cancel.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let progress_box = Box::new(ProgressCallback {
        f: Box::new(progress),
    });
    let progress_ptr = Box::into_raw(progress_box) as *mut c_void;

    let c_progress: Option<CProgressCallback> = Some(c_progress_wrapper);

    let result = decrypt_folder_impl(
        private_key,
        fingerprint,
        database,
        src,
        dst,
        ext,
        c_progress,
        progress_ptr,
        cancel,
    );

    let _ = unsafe { Box::from_raw(progress_ptr as *mut ProgressCallback) };
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_rel_path_rejects_traversal() {
        assert!(is_safe_rel_path(Path::new("file.txt")));
        assert!(is_safe_rel_path(Path::new("sub/dir/file.txt")));
        assert!(!is_safe_rel_path(Path::new("../evil.txt")));
        assert!(!is_safe_rel_path(Path::new("sub/../../evil.txt")));
        assert!(!is_safe_rel_path(Path::new("/etc/passwd")));
        assert!(!is_safe_rel_path(Path::new("")));
    }

    #[test]
    fn decrypt_atomic_never_clobbers_existing_destination() {
        let dir = tempfile::tempdir().unwrap();
        let (priv_key, pub_key) = crate::crypto::keys::generate_rsa_keypair(2048).unwrap();
        let plain = dir.path().join("plain.txt");
        let enc = dir.path().join("plain.txt.ciphernest");
        std::fs::write(&plain, b"payload").unwrap();
        crate::crypto::hybrid::encrypt_file_streaming(&plain, &enc, &pub_key, &mut |_, _| {})
            .unwrap();
        let dst = dir.path().join("out.txt");
        std::fs::write(&dst, b"keep me").unwrap();
        let mut progress = |_, _: u64| {};
        let r = decrypt_atomic(&enc, &dst, &priv_key, None, &mut progress);
        assert!(r.is_err());
        assert_eq!(std::fs::read(&dst).unwrap(), b"keep me");
        // No temp leftovers beside the destination.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp leftovers: {leftovers:?}");
    }

    #[test]
    fn normalize_ext_adds_dot() {
        assert_eq!(normalize_ext("vault"), ".vault");
        assert_eq!(normalize_ext(".vault"), ".vault");
        assert_eq!(normalize_ext("..vault"), ".vault");
    }
}
