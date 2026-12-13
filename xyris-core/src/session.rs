use crate::crypto::keys::{PrivateKey, PublicKey};
use crate::error::{Result, XyrisError};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, ZeroizeOnDrop};

struct SessionInner {
    private_key: Option<PrivateKey>,
    public_key: Option<PublicKey>,
    private_key_path: Option<String>,
    unlocked_at: Option<Instant>,
    idle_timeout: Duration,
    absolute_timeout: Duration,
}

impl Zeroize for SessionInner {
    fn zeroize(&mut self) {
        self.private_key = None;
        self.public_key = None;
        self.private_key_path = None;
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

        let mut inner = self.inner.lock().unwrap();
        inner.private_key = Some(private_key);
        inner.public_key = Some(public_key);
        inner.private_key_path = Some(path_str);
        inner.unlocked_at = Some(Instant::now());

        Ok(())
    }

    pub fn lock(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.private_key = None;
        inner.public_key = None;
        inner.unlocked_at = None;
    }

    pub fn is_unlocked(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.private_key.is_some() && !inner.is_expired()
    }

    pub fn private_key(&self) -> Result<PrivateKey> {
        let inner = self.inner.lock().unwrap();
        inner.private_key.as_ref().cloned().ok_or(XyrisError::NotInitialized)
    }

    pub fn public_key(&self) -> Result<PublicKey> {
        let inner = self.inner.lock().unwrap();
        inner.public_key.as_ref().cloned().ok_or(XyrisError::NotInitialized)
    }

    pub fn private_key_path(&self) -> Option<String> {
        let inner = self.inner.lock().unwrap();
        inner.private_key_path.clone()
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