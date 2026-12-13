pub mod app;
pub mod screens;

use crate::crypto::SessionManager;
use anyhow::Result;
use std::path::Path;

pub async fn run_tui(key_path: &Path, passphrase: Option<String>) -> Result<()> {
    let mut session_mgr = SessionManager::new();
    
    if let Some(pass) = passphrase {
        session_mgr.unlock(key_path, &pass).await?;
    }
    
    let mut app = app::App::new(session_mgr, Some(key_path.to_path_buf()));
    app.run().await?;
    
    Ok(())
}