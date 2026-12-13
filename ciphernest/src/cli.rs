use crate::crypto::{SessionManager, SessionExt};
use std::path::{Path, PathBuf};
use anyhow::{Context, Result};
use tokio::fs;

pub async fn run_encrypt(
    key_path: &Path,
    passphrase: Option<String>,
    source: std::path::PathBuf,
    destination: Option<std::path::PathBuf>,
) -> Result<()> {
    let passphrase = get_passphrase(passphrase).await?;
    
    let mut session_mgr = SessionManager::new();
    session_mgr.unlock(key_path, &passphrase).await?;
    
    let src = source;
    let dst = destination.unwrap_or_else(|| {
        if src.is_dir() {
            src.clone()
        } else {
            src.with_extension("ciphernest")
        }
    });

    println!("Encrypting: {}", src.display());
    
    let session_arc = session_mgr.get_session();
    let session_guard = session_arc.lock().unwrap();
    let session = session_guard.as_ref().context("Session not available")?;
    
    // Check if source is a directory
    if src.is_dir() {
        session.encrypt_folder(&src, &dst, |current, total, path: &Path| {
            if total > 0 {
                let pct = (current as f64 / total as f64) * 100.0;
                print!("\r{}: {:.1}% ({}/{} bytes)", path.file_name().unwrap().to_string_lossy(), pct, current, total);
            } else {
                print!("\r{}: {} bytes", path.file_name().unwrap().to_string_lossy(), current);
            }
            use std::io::Write;
            std::io::stdout().flush().ok();
        }).await?;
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
) -> Result<()> {
    let passphrase = get_passphrase(passphrase).await?;
    
    let mut session_mgr = SessionManager::new();
    session_mgr.unlock(key_path, &passphrase).await?;
    
    let src = source;
    let dst = destination.unwrap_or_else(|| src.clone());

    println!("Decrypting: {}", src.display());
    
    let session_arc = session_mgr.get_session();
    let session_guard = session_arc.lock().unwrap();
    let session = session_guard.as_ref().context("Session not available")?;
    
    // Check if source is a directory
    if src.is_dir() {
        session.decrypt_folder(&src, &dst, |current, total, path: &Path| {
            if total > 0 {
                let pct = (current as f64 / total as f64) * 100.0;
                print!("\r{}: {:.1}% ({}/{} bytes)", path.file_name().unwrap().to_string_lossy(), pct, current, total);
            } else {
                print!("\r{}: {} bytes", path.file_name().unwrap().to_string_lossy(), current);
            }
            use std::io::Write;
            std::io::stdout().flush().ok();
        }).await?;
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

pub async fn run_keygen() -> Result<()> {
    use ciphernest::crypto::keys::{generate_rsa_keypair, save_private_key_pem, save_public_key_pem};
    
    let key_dir = PathBuf::from("keys");
    
    // Check if key already exists
    let priv_path = key_dir.join("ciphernest_rsa_key");
    let pub_path = key_dir.join("ciphernest_rsa_key.pub");
    
    if priv_path.exists() {
        println!("Key already exists. Overwrite? [y/N]: ");
        use std::io::Write;
        std::io::stdout().flush().ok();
        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        if !input.trim().eq_ignore_ascii_case("y") {
            println!("Cancelled.");
            return Ok(());
        }
    }
    
    // Get passphrase (prompt twice for confirmation)
    let passphrase = get_passphrase(None).await?;
    let passphrase2 = get_passphrase_confirm().await?;
    
    if passphrase != passphrase2 {
        anyhow::bail!("Passphrases do not match");
    }
    
    println!("Generating 4096-bit RSA key pair...");
    
    let (priv_key, pub_key) = generate_rsa_keypair(4096)?;
    
    fs::create_dir_all(&key_dir).await?;
    
    let priv_path = key_dir.join("ciphernest_rsa_key");
    let pub_path = key_dir.join("ciphernest_rsa_key.pub");
    
    save_private_key_pem(&priv_key, &priv_path, Some(&passphrase))?;
    save_public_key_pem(&pub_key, &pub_path)?;
    
    println!("Private key: {}", priv_path.display());
    println!("Public key:  {}", pub_path.display());
    println!("Private key encrypted with passphrase");
    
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

async fn get_passphrase(passphrase: Option<String>) -> Result<String> {
    if let Some(p) = passphrase {
        return Ok(p);
    }
    
    // Try stdin if not a TTY
    if !atty::is(atty::Stream::Stdin) {
        let lines = get_stdin_lines();
        return Ok(lines.first().cloned().unwrap_or_default());
    }
    
    // Interactive prompt
    rpassword::prompt_password("Passphrase: ")
        .context("Failed to read passphrase")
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
    rpassword::prompt_password("Confirm passphrase: ")
        .context("Failed to read passphrase confirmation")
}