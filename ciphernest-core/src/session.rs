use crate::crypto::keys::{PrivateKey, PublicKey};
use crate::db::metadata::Database;
use crate::error::{Result, XyrisError};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, ZeroizeOnDrop};

struct SessionInner {
    private_key: Option<PrivateKey>,
    public_key: Option<PublicKey>,
    private_key_path: Option<String>,
    key_fingerprint: Option<String>,
    database: Option<Arc<Database>>,
    unlocked_at: Option<Instant>,
    idle_timeout: Duration,
    absolute_timeout: Duration,
}

impl Zeroize for SessionInner {
    fn zeroize(&mut self) {
        self.private_key = None;
        self.public_key = None;
        self.private_key_path = None;
        self.key_fingerprint = None;
        self.database = None;
        self.unlocked_at = None;
        // Duration and Instant don't need zeroizing
    }
}

impl Drop for SessionInner {
    fn drop(&mut self) {
        self.zeroize();
    }
}

pub struct Session {
    inner: Mutex<SessionInner>,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(SessionInner {
                private_key: None,
                public_key: None,
                private_key_path: None,
                key_fingerprint: None,
                database: None,
                unlocked_at: None,
                idle_timeout: Duration::from_secs(15 * 60), // 15 minutes
                absolute_timeout: Duration::from_secs(8 * 60 * 60), // 8 hours
            }),
        }
    }

    pub fn unlock(&self, privkey_path: &Path, passphrase: Option<&str>) -> Result<()> {
        let private_key = PrivateKey::load(privkey_path, passphrase)?;
        let public_key = private_key.public_key();
        let path_str = privkey_path.to_string_lossy().to_string();
        let fingerprint = crate::db::metadata::compute_fingerprint(&private_key);
        let db_path = privkey_path.with_extension("db");
        let database = Database::open_encrypted(&db_path, &private_key)?;

        let mut inner = self.inner.lock().unwrap();
        inner.private_key = Some(private_key);
        inner.public_key = Some(public_key);
        inner.private_key_path = Some(path_str);
        inner.key_fingerprint = Some(fingerprint);
        inner.database = Some(Arc::new(database));
        inner.unlocked_at = Some(Instant::now());

        Ok(())
    }

    pub fn lock(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.private_key = None;
        inner.public_key = None;
        inner.key_fingerprint = None;
        inner.database = None;
        inner.unlocked_at = None;
    }

    pub fn is_unlocked(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.private_key.is_some() && !inner.is_expired()
    }

    pub fn private_key(&self) -> Result<PrivateKey> {
        let inner = self.inner.lock().unwrap();
        if inner.is_expired() {
            return Err(XyrisError::NotInitialized);
        }
        inner.private_key.as_ref().cloned().ok_or(XyrisError::NotInitialized)
    }

    pub fn public_key(&self) -> Result<PublicKey> {
        let inner = self.inner.lock().unwrap();
        if inner.is_expired() {
            return Err(XyrisError::NotInitialized);
        }
        inner.public_key.as_ref().cloned().ok_or(XyrisError::NotInitialized)
    }

    pub fn private_key_path(&self) -> Option<String> {
        let inner = self.inner.lock().unwrap();
        inner.private_key_path.clone()
    }

    pub fn key_fingerprint(&self) -> Option<String> {
        let inner = self.inner.lock().unwrap();
        inner.key_fingerprint.clone()
    }

    pub fn database(&self) -> Option<Arc<Database>> {
        let inner = self.inner.lock().unwrap();
        if inner.is_expired() {
            return None;
        }
        inner.database.clone()
    }

    pub fn set_idle_timeout(&self, timeout: Duration) {
        let mut inner = self.inner.lock().unwrap();
        inner.idle_timeout = timeout;
    }

    pub fn set_absolute_timeout(&self, timeout: Duration) {
        let mut inner = self.inner.lock().unwrap();
        inner.absolute_timeout = timeout;
    }

    pub fn remaining_idle_time(&self) -> Option<Duration> {
        let inner = self.inner.lock().unwrap();
        inner.unlocked_at.map(|unlocked_at| {
            let elapsed = unlocked_at.elapsed();
            if elapsed >= inner.idle_timeout {
                Duration::ZERO
            } else {
                inner.idle_timeout - elapsed
            }
        })
    }

    pub fn remaining_absolute_time(&self) -> Option<Duration> {
        let inner = self.inner.lock().unwrap();
        inner.unlocked_at.map(|unlocked_at| {
            let elapsed = unlocked_at.elapsed();
            if elapsed >= inner.absolute_timeout {
                Duration::ZERO
            } else {
                inner.absolute_timeout - elapsed
            }
        })
    }
}

impl SessionInner {
    fn is_expired(&self) -> bool {
        if let Some(unlocked_at) = self.unlocked_at {
            let elapsed = unlocked_at.elapsed();
            elapsed >= self.idle_timeout || elapsed >= self.absolute_timeout
        } else {
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::{generate_rsa_keypair, save_private_key_pem};
    use tempfile::tempdir;

    #[test]
    fn expired_session_hides_keys_and_database() {
        let dir = tempdir().unwrap();
        let (priv_key, _) = generate_rsa_keypair(2048).unwrap();
        let key_path = dir.path().join("key.pem");
        save_private_key_pem(&priv_key, &key_path, Some("correct_passphrase")).unwrap();

        let session = Session::new();
        session.unlock(&key_path, Some("correct_passphrase")).unwrap();
        assert!(session.private_key().is_ok());
        assert!(session.database().is_some());

        // Expire immediately: getters must refuse to hand out key material.
        session.set_idle_timeout(Duration::ZERO);
        assert!(!session.is_unlocked());
        assert!(session.private_key().is_err());
        assert!(session.public_key().is_err());
        assert!(session.database().is_none());
    }
}