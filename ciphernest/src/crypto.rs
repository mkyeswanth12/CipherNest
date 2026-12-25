use ciphernest::{session::Session, XyrisError};
use std::path::Path;
use std::sync::{Arc, Mutex};
use anyhow::{Context, Result};

pub struct SessionManager {
    inner: Arc<Mutex<Option<Session>>>,
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(None::<Session>)),
        }
    }

    pub async fn unlock(&mut self, key_path: &Path, passphrase: &str) -> Result<()> {
        let session = Session::new();
        let pass_opt = (!passphrase.is_empty()).then_some(passphrase);
        session.unlock(key_path, pass_opt)
            .context("Failed to unlock session - check key path and passphrase")?;
        
        *self.inner.lock().unwrap() = Some(session);
        Ok(())
    }

    pub fn lock(&self) {
        match self.inner.lock().unwrap().take() {
            Some(session) => session.lock(),
            None => {},
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.inner.lock().unwrap()
            .as_ref()
            .map(|s: &Session| s.is_unlocked())
            .unwrap_or(false)
    }

    pub fn get_session(&self) -> Arc<Mutex<Option<Session>>> {
        self.inner.clone()
    }
}

// Extension trait for Session to add async methods
pub trait SessionExt {
    async fn encrypt_file<F>(&self, src: &Path, dst: &Path, progress: F) -> Result<()>
    where
        F: FnMut(u64, u64, &Path) + Send + 'static;
    
    async fn decrypt_file<F>(&self, src: &Path, dst: &Path, progress: F) -> Result<()>
    where
        F: FnMut(u64, u64, &Path) + Send + 'static;

    async fn encrypt_folder<F>(&self, src: &Path, dst: &Path, ext: &str, progress: F) -> Result<ciphernest::fs::OperationResult>
    where
        F: FnMut(u64, u64, &Path) + Send + 'static;
    
    async fn decrypt_folder<F>(&self, src: &Path, dst: &Path, ext: &str, progress: F) -> Result<ciphernest::fs::OperationResult>
    where
        F: FnMut(u64, u64, &Path) + Send + 'static;
}

impl SessionExt for Session {
    async fn encrypt_file<F>(&self, src: &Path, dst: &Path, mut progress: F) -> Result<()>
    where
        F: FnMut(u64, u64, &Path) + Send + 'static,
    {
        use tokio::task;
        use ciphernest::crypto::{encrypt_file_streaming, PublicKey};
        
        let src = src.to_path_buf();
        let dst = dst.to_path_buf();
        
        // Create parent directory if it doesn't exist
        if let Some(parent) = dst.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        
        // Get public key from session
        let public_key = self.public_key()?;
        
        let fingerprint = self.key_fingerprint().context("No key fingerprint")?;
        let database = self.database().context("Database not available")?;
        task::spawn_blocking(move || {
            ciphernest::fs::encrypt_single_rust(&public_key, &fingerprint, &database, &src, &dst, progress)
        }).await??;
        
        Ok(())
    }

    async fn decrypt_file<F>(&self, src: &Path, dst: &Path, mut progress: F) -> Result<()>
    where
        F: FnMut(u64, u64, &Path) + Send + 'static,
    {
        use tokio::task;
        use ciphernest::crypto::{decrypt_file_streaming, PrivateKey};
        
        let src = src.to_path_buf();
        let dst = dst.to_path_buf();
        
        // Create parent directory if it doesn't exist
        if let Some(parent) = dst.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        
        // Get private key from session
        let private_key = self.private_key()?;
        let fingerprint = self.key_fingerprint().context("No key fingerprint")?;
        let database = self.database().context("Database not available")?;

        task::spawn_blocking(move || {
            ciphernest::fs::decrypt_single_rust(&private_key, &fingerprint, &database, &src, &dst, progress)
        }).await??;
        
        Ok(())
    }

    async fn encrypt_folder<F>(&self, src: &Path, dst: &Path, ext: &str, progress: F) -> Result<ciphernest::fs::OperationResult>
    where
        F: FnMut(u64, u64, &Path) + Send + 'static,
    {
        use tokio::task;
        use ciphernest::fs::encrypt_folder_rust;
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        let src = src.to_path_buf();
        let dst = dst.to_path_buf();
        let ext = ext.to_string();
        let public_key = self.public_key()?;
        let fingerprint = self.key_fingerprint().context("No key fingerprint")?;
        let database = self.database().context("Database not available")?;

        let result = task::spawn_blocking(move || {
            let cancel = Arc::new(AtomicBool::new(false));
            encrypt_folder_rust(&public_key, &fingerprint, &database, &src, &dst, &ext, progress, Some(cancel))
        }).await??;

        Ok(result)
    }

    async fn decrypt_folder<F>(&self, src: &Path, dst: &Path, ext: &str, progress: F) -> Result<ciphernest::fs::OperationResult>
    where
        F: FnMut(u64, u64, &Path) + Send + 'static,
    {
        use tokio::task;
        use ciphernest::fs::decrypt_folder_rust;
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        let src = src.to_path_buf();
        let dst = dst.to_path_buf();
        let ext = ext.to_string();
        let private_key = self.private_key()?;
        let fingerprint = self.key_fingerprint().context("No key fingerprint")?;
        let database = self.database().context("Database not available")?;

        let result = task::spawn_blocking(move || {
            let cancel = Arc::new(AtomicBool::new(false));
            decrypt_folder_rust(&private_key, &fingerprint, &database, &src, &dst, &ext, progress, Some(cancel))
        }).await??;

        Ok(result)
    }
}
