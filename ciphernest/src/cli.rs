use crate::crypto::{SessionManager, SessionExt};
use std::path::{Path, PathBuf};
use anyhow::{Context, Result};
use tokio::fs;

/// Validate/normalize a user-supplied extension: returns it without the
/// leading dot. Rejects empty values, path separators, and whitespace.
fn normalize_extension(raw: &str) -> Result<String> {
    let ext = raw.trim().trim_start_matches('.');
    anyhow::ensure!(!ext.is_empty(), "Invalid extension: must not be empty");
    anyhow::ensure!(
        !ext.contains('/') && !ext.contains('\\') && !ext.chars().any(char::is_whitespace),
        "Invalid extension '{}': must not contain path separators or whitespace",
        raw
    );
    Ok(ext.to_string())
}

/// Print the per-folder outcome and fail (non-zero exit) if any file failed.
/// Successfully processed files stay processed; partial success is never
/// reported as complete success.
fn report_folder_result(verb: &str, result: &ciphernest::fs::OperationResult) -> Result<()> {
    println!(
        "\n{} complete: {}/{} files succeeded ({} failed)",
        verb,
        result.processed_files,
        result.total_files,
        result.failed_files.len()
    );
    for (path, reason) in &result.failed_files {
        eprintln!("  FAILED {}: {}", path.display(), reason);
    }
    anyhow::ensure!(
        result.failed_files.is_empty(),
        "{} failed for {} file(s)",
        verb,
        result.failed_files.len()
    );
    Ok(())
}

pub async fn run_encrypt(
    key_path: &Path,
    passphrase: Option<String>,
    source: std::path::PathBuf,
    destination: Option<std::path::PathBuf>,
    extension: &str,
) -> Result<()> {
    let extension = normalize_extension(extension)?;
    let passphrase = get_passphrase(passphrase).await?;

    let mut session_mgr = SessionManager::new();
    session_mgr.unlock(key_path, &passphrase).await?;

    let src = source;
    let dst = destination.unwrap_or_else(|| {
        if src.is_dir() {
            src.clone()
        } else {
            src.with_extension(&extension)
        }
    });

    println!("Encrypting: {}", src.display());
    
    let session_arc = session_mgr.get_session();
    let session_guard = session_arc.lock().unwrap();
    let session = session_guard.as_ref().context("Session not available")?;
    
    // Check if source is a directory
    if src.is_dir() {
        let result = session.encrypt_folder(&src, &dst, &extension, |current, total, path: &Path| {
            if total > 0 {
                let pct = (current as f64 / total as f64) * 100.0;
                print!("\r{}: {:.1}% ({}/{} bytes)", path.file_name().unwrap().to_string_lossy(), pct, current, total);
            } else {
                print!("\r{}: {} bytes", path.file_name().unwrap().to_string_lossy(), current);
            }
            use std::io::Write;
            std::io::stdout().flush().ok();
        }).await?;
        report_folder_result("Encryption", &result)?;
        return Ok(());
    } else {
        session.encrypt_file(&src, &dst, |current, total, path: &Path| {
            if total > 0 {
                let pct = (current as f64 / total as f64) * 100.0;
                print!("\r{}: {:.1}% ({}/{} bytes)", path.file_name().unwrap().to_string_lossy(), pct, current, total);
            } else {
                print!("\r{}: {} bytes", path.file_name().unwrap().to_string_lossy(), current);
            }
            use std::io::Write;
            std::io::stdout().flush().ok();
        }).await?;
    }

    println!("\nEncryption complete!");
    Ok(())
}

pub async fn run_decrypt(
    key_path: &Path,
    passphrase: Option<String>,
    source: std::path::PathBuf,
    destination: Option<std::path::PathBuf>,
    extension: &str,
) -> Result<()> {
    let extension = normalize_extension(extension)?;
    let passphrase = get_passphrase(passphrase).await?;
    
    let mut session_mgr = SessionManager::new();
    session_mgr.unlock(key_path, &passphrase).await?;
    
    let src = source;

    println!("Decrypting: {}", src.display());

    let session_arc = session_mgr.get_session();
    let session_guard = session_arc.lock().unwrap();
    let session = session_guard.as_ref().context("Session not available")?;

    // Default destination: folders decrypt in place; single files decrypt
    // to their original filename (from the DB, so moved files still recover
    // their name), falling back to stripping the encrypted extension.
    let dst = match destination {
        Some(d) => d,
        None if src.is_dir() => src.clone(),
        None => {
            let parent = src.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            let stored_basename = src.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            let original_basename = session
                .database()
                .zip(session.key_fingerprint())
                .and_then(|(db, fp)| {
                    db.get_latest_encrypted_file_by_stored_basename(&fp, &stored_basename)
                        .ok()
                        .flatten()
                        .and_then(|rec| {
                            Path::new(&rec.stored_rel_path)
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                        })
                })
                .unwrap_or_else(|| {
                    let ext_suffix = format!(".{}", extension);
                    stored_basename
                        .strip_suffix(&ext_suffix)
                        .or_else(|| stored_basename.strip_suffix(".ciphernest"))
                        .or_else(|| stored_basename.strip_suffix(".xyris"))
                        .unwrap_or(&stored_basename)
                        .to_string()
                });
            parent.join(original_basename)
        }
    };
    
    // Check if source is a directory
    if src.is_dir() {
        let result = session.decrypt_folder(&src, &dst, &extension, |current, total, path: &Path| {
            if total > 0 {
                let pct = (current as f64 / total as f64) * 100.0;
                print!("\r{}: {:.1}% ({}/{} bytes)", path.file_name().unwrap().to_string_lossy(), pct, current, total);
            } else {
                print!("\r{}: {} bytes", path.file_name().unwrap().to_string_lossy(), current);
            }
            use std::io::Write;
            std::io::stdout().flush().ok();
        }).await?;
        report_folder_result("Decryption", &result)?;
        return Ok(());
    } else {
        session.decrypt_file(&src, &dst, |current, total, path: &Path| {
            if total > 0 {
                let pct = (current as f64 / total as f64) * 100.0;
                print!("\r{}: {:.1}% ({}/{} bytes)", path.file_name().unwrap().to_string_lossy(), pct, current, total);
            } else {
                print!("\r{}: {} bytes", path.file_name().unwrap().to_string_lossy(), current);
            }
            use std::io::Write;
            std::io::stdout().flush().ok();
        }).await?;
    }

    println!("\nDecryption complete!");
    Ok(())
}

/// Resolve target `(private_key_path, public_key_path)` for `ciphernest keygen`.
/// Directory targets (existing directories or paths ending with `/`) receive
/// `ciphernest_rsa_key` and `ciphernest_rsa_key.pub` inside that directory;
/// file targets use the given path and append `.pub` for the public key.
fn resolve_keygen_paths(key_path: &Path) -> (PathBuf, PathBuf) {
    let raw = key_path.to_string_lossy();
    let is_dir_target = key_path.is_dir()
        || raw.ends_with('/')
        || (cfg!(windows) && raw.ends_with('\\'));

    let priv_path = if is_dir_target {
        key_path.join("ciphernest_rsa_key")
    } else {
        key_path.to_path_buf()
    };

    let mut pub_os = priv_path.as_os_str().to_os_string();
    pub_os.push(".pub");
    let pub_path = PathBuf::from(pub_os);
    (priv_path, pub_path)
}

fn keygen_passphrase_prompt(priv_path: &Path) -> String {
    format!(
        "Enter passphrase for \"{}\" (empty for no passphrase): ",
        priv_path.display()
    )
}

pub async fn run_keygen(key_path: &Path, passphrase: Option<String>) -> Result<()> {
    use ciphernest::crypto::keys::{generate_rsa_keypair, save_private_key_pem, save_public_key_pem};

    let (priv_path, pub_path) = resolve_keygen_paths(key_path);

    if priv_path.exists() || pub_path.exists() {
        println!("Key already exists ({}). Overwrite? [y/N]: ", priv_path.display());
        use std::io::Write;
        std::io::stdout().flush().ok();
        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        if !input.trim().eq_ignore_ascii_case("y") {
            println!("Cancelled.");
            return Ok(());
        }
    }

    // Get passphrase (prompt twice for confirmation when interactive)
    let prompt = keygen_passphrase_prompt(&priv_path);
    let passphrase = match passphrase {
        Some(p) => p,
        None => {
            let p1 = get_passphrase_prompted(None, &prompt).await?;
            let p2 = get_passphrase_confirm().await?;
            if p1 != p2 {
                anyhow::bail!("Passphrases do not match");
            }
            p1
        }
    };

    println!("Generating 4096-bit RSA key pair...");

    let (priv_key, pub_key) = generate_rsa_keypair(4096)?;

    let key_dir = priv_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let dir_existed = key_dir.exists();
    fs::create_dir_all(&key_dir).await?;
    #[cfg(unix)]
    {
        let default_dir = crate::default_key_path_buf()
            .parent()
            .map(|p| p.to_path_buf());
        if !dir_existed || default_dir.as_deref() == Some(key_dir.as_path()) {
            use std::os::unix::fs::PermissionsExt;
            let _ = tokio::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).await;
        }
    }

    let pass_opt = (!passphrase.is_empty()).then_some(passphrase.as_str());
    save_private_key_pem(&priv_key, &priv_path, pass_opt)?;
    save_public_key_pem(&pub_key, &pub_path)?;

    let abs_priv = std::path::absolute(&priv_path).unwrap_or_else(|_| priv_path.clone());
    let key_name = crate::key_registry::key_name_for_path(&abs_priv);
    if let Err(e) = crate::key_registry::record_key(
        &crate::key_registry::registry_path(),
        &key_name,
        &abs_priv,
    ) {
        eprintln!("Warning: failed to update key registry: {}", e);
    }

    println!("Private key: {}", priv_path.display());
    println!("Public key:  {}", pub_path.display());
    if pass_opt.is_some() {
        println!("Private key encrypted with passphrase");
    } else {
        println!("Private key saved without passphrase (unencrypted)");
    }

    Ok(())
}

fn format_keygen_list(entries: &[crate::key_registry::KeyRegistryEntry]) -> String {
    if entries.is_empty() {
        return "No keys found.".to_string();
    }
    let width = entries.iter().map(|e| e.name.len()).max().unwrap_or(4).max(4);
    let mut lines = Vec::with_capacity(entries.len() + 1);
    lines.push(format!("{:<width$}  PATH", "NAME", width = width));
    for entry in entries {
        let suffix = if Path::new(&entry.path).is_file() {
            ""
        } else {
            " (missing)"
        };
        lines.push(format!("{:<width$}  {}{}", entry.name, entry.path, suffix, width = width));
    }
    lines.join("\n")
}

pub async fn run_keygen_list() -> Result<()> {
    use crate::key_registry::{discover_keys, load_registry, merge_entries, registry_path};

    let default_dir = crate::default_key_path_buf()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("keys"));

    let entries = merge_entries(
        load_registry(&registry_path()),
        discover_keys(&default_dir),
    );
    println!("{}", format_keygen_list(&entries));
    Ok(())
}

pub async fn run_status(
    key_path: &Path,
    passphrase: Option<String>,
) -> Result<()> {
    let mut session_mgr = SessionManager::new();
    
    if let Some(pass) = passphrase {
        session_mgr.unlock(key_path, &pass).await?;
    } else {
        // Try without passphrase first
        let _ = session_mgr.unlock(key_path, "").await;
    }
    
    if session_mgr.is_unlocked() {
        println!("Session: UNLOCKED");
    } else {
        println!("Session: LOCKED");
    }
    
    Ok(())
}

pub async fn run_list(
    key_path: &Path,
    passphrase: Option<String>,
    path_filter: Option<PathBuf>,
    long: bool,
) -> Result<()> {
    let passphrase = get_passphrase(passphrase).await?;

    let mut session_mgr = SessionManager::new();
    session_mgr.unlock(key_path, &passphrase).await?;

    let session_arc = session_mgr.get_session();
    let session_guard = session_arc.lock().unwrap();
    let session = session_guard.as_ref().context("Session not available")?;

    let fingerprint = session.key_fingerprint().context("No key fingerprint")?;
    let db = session.database().context("Database not available")?;

    // Vaults come back newest first. Encrypt and decrypt operations each
    // create a vault, so the same stored file can appear in several vaults.
    // Keep only the latest record per (vault root, stored_name), then show
    // only files whose latest state is still "encrypted".
    let vaults = db.get_recent_vaults(&fingerprint, 100)?;
    let mut latest: std::collections::HashMap<(String, String), _> = std::collections::HashMap::new();
    let mut vault_root: std::collections::HashMap<i64, String> = std::collections::HashMap::new();

    for vault in &vaults {
        if let Some(filter) = &path_filter {
            let filter_str = filter.to_string_lossy();
            let filter_trimmed = filter_str.trim_end_matches('/');
            if vault.root_path.trim_end_matches('/') != filter_trimmed {
                continue;
            }
        }
        vault_root.insert(vault.id, vault.root_path.clone());
        for file in db.get_encrypted_files_by_vault(vault.id)? {
            latest
                .entry((vault.root_path.clone(), file.stored_name.clone()))
                .or_insert(file);
        }
    }

    // Reconcile with disk: skip records whose stored file was deleted
    // after encryption (they can never be decrypted again).
    let mut files: Vec<_> = latest
        .into_values()
        .filter(|f| f.state == "encrypted")
        .filter(|f| {
            match vault_root.get(&f.vault_id) {
                Some(root) if !root.is_empty() => Path::new(root).join(&f.stored_name).exists(),
                _ => true, // unknown root: don't hide the record
            }
        })
        .collect();

    if files.is_empty() {
        println!("No encrypted files found.");
        return Ok(());
    }
    files.sort_by(|a, b| a.stored_rel_path.cmp(&b.stored_rel_path));

    println!("Encrypted files ({}):", files.len());
    for file in &files {
        if long {
            let root = vault_root.get(&file.vault_id).map(|s| s.as_str()).unwrap_or("");
            println!(
                "  {}  ({} bytes)  [{}]  stored: {}  vault: {}",
                file.stored_rel_path, file.size_bytes, file.state, file.stored_name, root
            );
        } else {
            println!("  {}", file.stored_rel_path);
        }
    }
    Ok(())
}

/// Migration command modes (`ciphernest migrate [...]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrateMode {
    Migrate,
    Resume,
    Rollback,
    CleanupBackup,
}

/// Exit codes for `ciphernest migrate`: 0 success, 2 user cancellation,
/// 3 invalid input, 4 authentication failure, 5 migration failure,
/// 6 recovery required, 7 cleanup refused.
fn migrate_exit_code(e: &ciphernest::db::MigrateError) -> i32 {
    use ciphernest::db::MigrateError as E;
    match e {
        E::AuthFailed => 4,
        E::InvalidInput(_) => 3,
        E::RecoveryRequired(_) => 6,
        E::CleanupRefused(_) => 7,
        E::Migration(_) => 5,
    }
}

fn confirm_cleanup_backup() -> Result<bool> {
    use std::io::Write;
    if !atty::is(atty::Stream::Stdin) {
        // Non-TTY: confirmation is the second stdin line (first is the
        // passphrase, via the shared cached line reader). With
        // --passphrase-stdin the whole stdin was already consumed as the
        // passphrase, so this fails closed (cancelled).
        let lines = get_stdin_lines();
        return Ok(lines.get(1).map(|s| s.trim() == "delete").unwrap_or(false));
    }
    print!("Type 'delete' to permanently delete the legacy backup: ");
    std::io::stdout().flush().ok();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .context("Failed to read confirmation")?;
    Ok(line.trim() == "delete")
}

/// Explicit v1 → v2 migration orchestration. Normal unlock never migrates;
/// this command is the only entry point. Returns a process exit code.
pub async fn run_migrate(
    key_path: &Path,
    passphrase: Option<String>,
    mode: MigrateMode,
) -> Result<i32> {
    let passphrase = get_passphrase(passphrase).await?;
    let key_buf = key_path.to_path_buf();

    match mode {
        MigrateMode::Migrate | MigrateMode::Resume => {
            let key_clone = key_buf.clone();
            let pass_clone = passphrase.clone();
            let resume = mode == MigrateMode::Resume;
            let result = tokio::task::spawn_blocking(move || {
                let pass_opt = (!pass_clone.is_empty()).then_some(pass_clone.as_str());
                if resume {
                    ciphernest::db::resume_migration(&key_clone, pass_opt)
                } else {
                    ciphernest::db::migrate_vault(&key_clone, pass_opt)
                }
            })
            .await
            .context("migration task failed")?;
            match result {
                Ok(outcome) => {
                    if outcome.already_v2 {
                        println!("Database is already migrated to v2 (vmk-v2).");
                    } else if outcome.resumed {
                        println!("Migration resumed and completed successfully.");
                    } else {
                        println!("Migration completed successfully (v1 → v2).");
                    }
                    println!(
                        "Legacy backup retained at: {}",
                        outcome.backup_path.display()
                    );
                    println!("The backup is deleted only via an explicit `ciphernest migrate --cleanup-backup` run.");
                    Ok(0)
                }
                Err(e) => {
                    eprintln!("Migration failed: {e}");
                    if let ciphernest::db::MigrateError::RecoveryRequired(c) = &e {
                        eprintln!("Recovery classification: {:?} — {}", c.action, c.reason);
                        eprintln!("All artifacts preserved. Re-run `ciphernest migrate --resume` or `ciphernest migrate --rollback` if safe, or recover manually per KEY_MIGRATION_PLAN.md.");
                    }
                    Ok(migrate_exit_code(&e))
                }
            }
        }
        MigrateMode::Rollback => {
            let key_clone = key_buf.clone();
            let pass_clone = passphrase.clone();
            let result = tokio::task::spawn_blocking(move || {
                let pass_opt = (!pass_clone.is_empty()).then_some(pass_clone.as_str());
                ciphernest::db::rollback_vault(&key_clone, pass_opt)
            })
            .await
            .context("rollback task failed")?;
            match result {
                Ok(report) => {
                    println!("Rollback completed.");
                    println!("  VMK envelope removed: {}", report.envelope_removed);
                    if let Some(p) = &report.preserved_v2_path {
                        println!("  Displaced v2 database preserved at: {}", p.display());
                    }
                    println!("The legacy backup was NOT deleted; it remains the authoritative v1 database copy.");
                    Ok(0)
                }
                Err(e) => {
                    eprintln!("Rollback failed: {e}");
                    Ok(migrate_exit_code(&e))
                }
            }
        }
        MigrateMode::CleanupBackup => {
            if !confirm_cleanup_backup()? {
                println!("Cleanup cancelled; legacy backup retained.");
                return Ok(2);
            }
            let key_clone = key_buf.clone();
            let pass_clone = passphrase.clone();
            let result = tokio::task::spawn_blocking(move || {
                let pass_opt = (!pass_clone.is_empty()).then_some(pass_clone.as_str());
                ciphernest::db::cleanup_legacy_backup(&key_clone, pass_opt, true)
            })
            .await
            .context("cleanup task failed")?;
            match result {
                Ok(outcome) => {
                    if outcome.already_cleaned {
                        println!("Legacy backup was already cleaned up.");
                    } else {
                        println!("Legacy backup deleted: {}", outcome.backup_path.display());
                    }
                    Ok(0)
                }
                Err(e) => {
                    eprintln!("Backup cleanup refused/failed: {e}");
                    Ok(migrate_exit_code(&e))
                }
            }
        }
    }
}

use std::sync::Mutex;

static STDIN_LINES: Mutex<Option<Vec<String>>> = Mutex::new(None);

fn get_stdin_lines() -> Vec<String> {
    let mut guard = STDIN_LINES.lock().unwrap();
    if guard.is_none() {
        use std::io::Read;
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf).unwrap_or_default();
        *guard = Some(buf.lines().map(|s| s.trim().to_string()).collect());
    }
    guard.as_ref().unwrap().clone()
}

async fn get_passphrase_prompted(passphrase: Option<String>, prompt: &str) -> Result<String> {
    if let Some(p) = passphrase {
        return Ok(p);
    }

    // Try stdin if not a TTY
    if !atty::is(atty::Stream::Stdin) {
        let lines = get_stdin_lines();
        return Ok(lines.first().cloned().unwrap_or_default());
    }

    // Interactive prompt
    rpassword::prompt_password(prompt)
        .context("Failed to read passphrase")
}

async fn get_passphrase(passphrase: Option<String>) -> Result<String> {
    get_passphrase_prompted(passphrase, "Passphrase: ").await
}

async fn get_passphrase_confirm() -> Result<String> {
    if !atty::is(atty::Stream::Stdin) {
        let lines = get_stdin_lines();
        if lines.len() >= 2 {
            return Ok(lines[1].clone());
        } else if lines.len() == 1 {
            return Ok(lines[0].clone());
        }
        return Ok("".to_string());
    }

    // Interactive prompt for confirmation
    rpassword::prompt_password("Enter same passphrase again: ")
        .context("Failed to read passphrase confirmation")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciphernest::fs::OperationResult;
    use std::path::PathBuf;

    fn result(total: usize, processed: usize, failed: Vec<(PathBuf, String)>) -> OperationResult {
        OperationResult {
            total_files: total,
            processed_files: processed,
            failed_files: failed,
            bytes_processed: 0,
        }
    }

    #[test]
    fn migrate_exit_codes_distinguish_outcomes() {
        use ciphernest::db::{
            MigrateError, MigrationError, RecoveryAction, RecoveryClassification,
        };
        assert_eq!(migrate_exit_code(&MigrateError::AuthFailed), 4);
        assert_eq!(
            migrate_exit_code(&MigrateError::InvalidInput("x".into())),
            3
        );
        assert_eq!(
            migrate_exit_code(&MigrateError::RecoveryRequired(RecoveryClassification {
                action: RecoveryAction::InconsistentState,
                reason: "test",
            })),
            6
        );
        assert_eq!(migrate_exit_code(&MigrateError::CleanupRefused("test")), 7);
        assert_eq!(
            migrate_exit_code(&MigrateError::Migration(MigrationError::Locked)),
            5
        );
    }

    #[test]
    fn report_all_succeeded_is_ok() {
        assert!(report_folder_result("Decryption", &result(3, 3, vec![])).is_ok());
    }

    #[test]
    fn report_partial_failure_is_error() {
        let r = result(3, 2, vec![(PathBuf::from("bad.ciphernest"), "corrupt".into())]);
        assert!(report_folder_result("Decryption", &r).is_err());
    }

    #[test]
    fn report_all_failed_is_error() {
        let r = result(2, 0, vec![
            (PathBuf::from("a.ciphernest"), "x".into()),
            (PathBuf::from("b.ciphernest"), "y".into()),
        ]);
        assert!(report_folder_result("Decryption", &r).is_err());
    }

    #[test]
    fn report_empty_folder_is_ok() {
        assert!(report_folder_result("Decryption", &result(0, 0, vec![])).is_ok());
    }

    #[test]
    fn normalize_extension_rules() {
        assert_eq!(normalize_extension("vault").unwrap(), "vault");
        assert_eq!(normalize_extension(".vault").unwrap(), "vault");
        assert!(normalize_extension("").is_err());
        assert!(normalize_extension("a/b").is_err());
        assert!(normalize_extension("a b").is_err());
    }

    #[test]
    fn resolve_keygen_paths_handles_dirs_and_files() {
        let dir = std::env::temp_dir().join(format!("ciphernest-keygen-path-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (priv_dir, pub_dir) = resolve_keygen_paths(&dir);
        assert_eq!(priv_dir, dir.join("ciphernest_rsa_key"));
        assert_eq!(pub_dir, dir.join("ciphernest_rsa_key.pub"));

        let trailing = PathBuf::from(format!("{}/", dir.join("newdir").display()));
        let (priv_trail, pub_trail) = resolve_keygen_paths(&trailing);
        assert_eq!(priv_trail, trailing.join("ciphernest_rsa_key"));
        assert_eq!(pub_trail, trailing.join("ciphernest_rsa_key.pub"));

        let custom = dir.join("work.pem");
        let (priv_file, pub_file) = resolve_keygen_paths(&custom);
        assert_eq!(priv_file, custom);
        assert_eq!(pub_file, dir.join("work.pem.pub"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_keygen_list_handles_empty_and_missing() {
        use crate::key_registry::KeyRegistryEntry;

        assert_eq!(format_keygen_list(&[]), "No keys found.");

        let dir = std::env::temp_dir().join(format!("ciphernest-keygen-list-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let existing = dir.join("ciphernest_rsa_key");
        std::fs::write(&existing, b"k").unwrap();
        let missing = dir.join("gone_rsa_key");

        let rendered = format_keygen_list(&[
            KeyRegistryEntry {
                name: "default".to_string(),
                path: existing.to_string_lossy().to_string(),
            },
            KeyRegistryEntry {
                name: "gone".to_string(),
                path: missing.to_string_lossy().to_string(),
            },
        ]);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines[0], "NAME     PATH");
        assert_eq!(lines[1], format!("default  {}", existing.display()));
        assert_eq!(lines[2], format!("gone     {} (missing)", missing.display()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keygen_passphrase_prompt_includes_target_path() {
        let prompt = keygen_passphrase_prompt(Path::new("/home/xyris-brain/Desktop/xkey/ciphernest_rsa_key"));
        assert_eq!(
            prompt,
            "Enter passphrase for \"/home/xyris-brain/Desktop/xkey/ciphernest_rsa_key\" (empty for no passphrase): "
        );
    }

    #[tokio::test]
    async fn empty_passphrase_unencrypted_key_unlocks_and_encrypted_key_rejects_empty() {
        use ciphernest::crypto::keys::{generate_rsa_keypair, save_private_key_pem};

        let dir = std::env::temp_dir().join(format!("ciphernest-empty-pass-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (priv_key, _) = generate_rsa_keypair(2048).unwrap();
        let unenc_path = dir.join("unencrypted_rsa_key");
        save_private_key_pem(&priv_key, &unenc_path, None).unwrap();

        let mut mgr = SessionManager::new();
        mgr.unlock(&unenc_path, "").await.unwrap();
        assert!(mgr.is_unlocked());
        assert!(mgr.unlock(&unenc_path, "wrong").await.is_err());

        let enc_path = dir.join("encrypted_rsa_key");
        save_private_key_pem(&priv_key, &enc_path, Some("secret")).unwrap();
        assert!(mgr.unlock(&enc_path, "").await.is_err());
        mgr.unlock(&enc_path, "secret").await.unwrap();
        assert!(mgr.is_unlocked());

        let _ = std::fs::remove_dir_all(&dir);
    }
}