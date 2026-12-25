pub mod login;
pub mod browser;
pub mod key_manager;
pub mod settings;
pub mod status;

pub use login::LoginScreen;
pub use browser::BrowserScreen;
pub use key_manager::KeyManagerScreen;
pub use settings::SettingsScreen;
pub use status::StatusScreen;

use crate::crypto::SessionManager;
use anyhow::Result;
use crossterm::event::KeyEvent;
use ratatui::Frame;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Login,
    Browser,
    KeyManager,
    Settings,
    Status,
    Quit,
}

pub trait ScreenImpl {
    fn render(&mut self, f: &mut Frame, area: ratatui::layout::Rect);
    async fn handle_key(&mut self, key: KeyEvent) -> Result<Option<Screen>>;
}