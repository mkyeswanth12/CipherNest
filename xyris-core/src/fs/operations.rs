use crate::crypto::hybrid::{decrypt_file_streaming, encrypt_file_streaming};
use crate::crypto::keys::PrivateKey;
use crate::error::{Result, XyrisError};
use crate::fs::scanner::{FileEntry, filter_decryptable, filter_encryptable, scan_directory};
use crate::session::Session;
use std::os::raw::{c_void, c_ulonglong};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::collections::HashMap;

// Type for the C progress callback
type CProgressCallback = extern "C" fn(ctx: *mut std::os::raw::c_void, current: u64, total: u64, path: *const std::os::raw::c_char);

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

fn hash_filename(filename: &str) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    filename.hash(&mut hasher);
    format!("{:x}.xyris", hasher.finish())
}

pub fn encrypt_folder(
    session: &Session,
    src: &Path,
    dst: &Path,
    cb: Option<extern "C" fn(ctx: *mut std::os::raw::c_void, current: u64, total: u64, path: *const std::os::raw::c_char)>,
    cb_ctx: *mut std::os::raw::c_void,
    cancel: Arc<AtomicBool>,
) -> Result<OperationResult> {
    eprintln!("DEBUG encrypt_folder: src={:?}, dst={:?}", src, dst);
    let entries = match scan_directory(src, false) {
        Ok(e) => {
            eprintln!("DEBUG: scan_directory returned {} entries", e.len());
            e
        },
        Err(e) => {
            eprintln!("ERROR in scan_directory: {}", e);
            return Err(e);
        }
    };
    let encryptable = filter_encryptable(&entries);
    eprintln!("DEBUG: filter_encryptable returned {} entries", encryptable.len());
    let mut result = OperationResult {
        total_files: encryptable.len(),
        ..Default::default()
    };

    eprintln!("DEBUG: About to get public key");
    let public_key = match session.public_key() {
        Ok(pk) => {
            eprintln!("DEBUG: Got public key");
            pk
        },
        Err(e) => {
            eprintln!("ERROR getting public key: {}", e);
            return Err(e);
        }
    };
    eprintln!("DEBUG: Got public key");

    // Track original -> encrypted mapping for decryption
    let mut rename_map = HashMap::new();

    for entry in encryptable {
        if cancel.load(Ordering::Relaxed) {
            break;
        }

        let src_path = &entry.path;
        let rel_path = &entry.relative_path;
        
        // Hash the full filename (including extension)
        let filename = rel_path.file_name().unwrap().to_string_lossy();
        let hashed_name = hash_filename(&filename);
        let dst_path = src_path.parent().unwrap().join(&hashed_name);

        eprintln!("DEBUG: src_path={:?}, dst_path={:?}", src_path, dst_path);

        let mut file_progress = |current: u64, total: u64| {
            if let Some(cb) = cb {
                let c_path = std::ffi::CString::new(src_path.to_string_lossy().as_bytes()).unwrap();
                cb(cb_ctx, current, total, c_path.as_ptr());
            }
        };

        match encrypt_file_streaming(src_path, &dst_path, &public_key, &mut file_progress) {
            Ok(_) => {
                // Delete original file after successful encryption
                if let Err(e) = std::fs::remove_file(src_path) {
                    eprintln!("WARNING: Failed to delete original file {:?}: {}", src_path, e);
                }
                // Store mapping for decryption
                rename_map.insert(hashed_name, filename.to_string());
                result.processed_files += 1;
                result.bytes_processed += entry.size;
            }
            Err(e) => {
                eprintln!("ERROR encrypting {:?}: {}", src_path, e);
                result.failed_files.push((src_path.to_path_buf(), e.to_string()));
            }
        }
    }

    // Save the rename map for decryption
    if !rename_map.is_empty() {
        let map_path = src.join(".xyris_map");
        let json = serde_json::to_string(&rename_map).unwrap();
        std::fs::write(&map_path, json).ok();
    }

    Ok(result)
}

pub fn decrypt_folder(
    session: &Session,
    src: &Path,
    dst: &Path,
    cb: Option<extern "C" fn(ctx: *mut std::os::raw::c_void, current: u64, total: u64, path: *const std::os::raw::c_char)>,
    cb_ctx: *mut std::os::raw::c_void,
    cancel: Arc<AtomicBool>,
) -> Result<OperationResult> {
    // Read the rename map
    let map_path = src.join(".xyris_map");
    let rename_map: HashMap<String, String> = if map_path.exists() {
        let json = std::fs::read_to_string(&map_path).unwrap_or_default();
        serde_json::from_str(&json).unwrap_or_default()
    } else {
        HashMap::new()
    };

    let entries = scan_directory(src, false)?;
    let decryptable = filter_decryptable(&entries);

    let mut result = OperationResult {
        total_files: decryptable.len(),
        ..Default::default()
    };

    let private_key = session.private_key()?;

    for entry in decryptable {
        if cancel.load(Ordering::Relaxed) {
            break;
        }

        let src_path = &entry.path;
        let rel_path = &entry.relative_path;
        
        // Get original filename from map, or fallback to removing .xyris
        let rel_str = rel_path.to_string_lossy();
        let rel_str_owned = rel_str.to_string();
        let original_name = rename_map.get(&rel_str_owned).cloned().unwrap_or_else(|| {
            if rel_str_owned.ends_with(".xyris") {
                rel_str_owned[..rel_str_owned.len() - 6].to_string()
            } else {
                rel_str_owned.to_string()
            }
        });
        
        let dst_path = src_path.parent().unwrap().join(&original_name);

        eprintln!("DEBUG: src_path={:?}, dst_path={:?}", src_path, dst_path);

        let mut file_progress = |current: u64, total: u64| {
            if let Some(cb) = cb {
                let c_path = std::ffi::CString::new(src_path.to_string_lossy().as_bytes()).unwrap();
                cb(cb_ctx, current, total, c_path.as_ptr());
            }
        };

        match decrypt_file_streaming(src_path, &dst_path, &private_key, &mut file_progress) {
            Ok(_) => {
                // Delete encrypted file after successful decryption
                if let Err(e) = std::fs::remove_file(src_path) {
                    eprintln!("WARNING: Failed to delete encrypted file {:?}: {}", src_path, e);
                }
                result.processed_files += 1;
                result.bytes_processed += entry.size;
            }
            Err(e) => {
                result.failed_files.push((src_path.to_path_buf(), e.to_string()));
            }
        }
    }

    // Remove the map file after successful decryption
    let map_path = src.join(".xyris_map");
    if map_path.exists() {
        std::fs::remove_file(&map_path).ok();
    }

    Ok(result)
}

pub fn encrypt_single(
    session: &Session,
    src: &Path,
    dst: &Path,
    cb: Option<extern "C" fn(ctx: *mut std::os::raw::c_void, current: u64, total: u64, path: *const std::os::raw::c_char)>,
    cb_ctx: *mut std::os::raw::c_void,
) -> Result<()> {
    let public_key = match session.public_key() {
        Ok(pk) => pk,
        Err(e) => return Err(e),
    };
    let mut file_progress = |current: u64, total: u64| {
        if let Some(cb) = cb {
            let c_path = std::ffi::CString::new(src.to_string_lossy().as_bytes()).unwrap();
            cb(cb_ctx, current, total, c_path.as_ptr());
        }
    };
    encrypt_file_streaming(src, dst, &public_key, &mut file_progress)
}

pub fn decrypt_single(
    session: &Session,
    src: &Path,
    dst: &Path,
    cb: Option<extern "C" fn(ctx: *mut std::os::raw::c_void, current: u64, total: u64, path: *const std::os::raw::c_char)>,
    cb_ctx: *mut std::os::raw::c_void,
) -> Result<()> {
    let private_key = session.private_key()?;
    let mut file_progress = |current: u64, total: u64| {
        if let Some(cb) = cb {
            let c_path = std::ffi::CString::new(src.to_string_lossy().as_bytes()).unwrap();
            cb(cb_ctx, current, total, c_path.as_ptr());
        }
    };
    decrypt_file_streaming(src, dst, &private_key, &mut file_progress)
}