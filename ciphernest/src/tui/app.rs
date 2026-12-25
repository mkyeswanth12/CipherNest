use crate::crypto::SessionManager;
use crate::tui::screens::{Screen, LoginScreen, BrowserScreen, KeyManagerScreen, SettingsScreen, StatusScreen};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph},
    Terminal,
};
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct App {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
    session_mgr: Arc<Mutex<SessionManager>>,
    current_screen: Screen,
    login_screen: LoginScreen,
    browser_screen: BrowserScreen,
    key_manager_screen: KeyManagerScreen,
    settings_screen: SettingsScreen,
    status_screen: StatusScreen,
    running: bool,
}

impl App {
    pub fn new(session_mgr: SessionManager, key_path: Option<PathBuf>) -> Self {
        let backend = CrosstermBackend::new(io::stdout());
        let terminal = Terminal::new(backend).unwrap();
        
        let session_mgr = Arc::new(Mutex::new(session_mgr));
        let start_path = std::env::current_dir().ok();
        
        Self {
            terminal,
            session_mgr: session_mgr.clone(),
            current_screen: Screen::Login,
            login_screen: LoginScreen::new(session_mgr.clone(), key_path),
            browser_screen: BrowserScreen::new(session_mgr.clone(), start_path),
            key_manager_screen: KeyManagerScreen::new(),
            settings_screen: SettingsScreen::new(),
            status_screen: StatusScreen::new(),
            running: true,
        }
    }

    pub async fn run(&mut self) -> Result<()> {
        // Setup terminal
        crossterm::terminal::enable_raw_mode()?;
        crossterm::execute!(io::stdout(), crossterm::terminal::EnterAlternateScreen, crossterm::event::EnableBracketedPaste)?;

        let res = self.run_loop().await;

        // Cleanup
        crossterm::execute!(io::stdout(), crossterm::event::DisableBracketedPaste, crossterm::terminal::LeaveAlternateScreen)?;
        crossterm::terminal::disable_raw_mode()?;

        res
    }

    async fn run_loop(&mut self) -> Result<()> {
        while self.running {
            // Draw
            self.terminal.draw(|f| {
                let area = f.area();
                
                // Title bar
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Length(3), Constraint::Min(0)])
                    .split(area);
                
                let title = Paragraph::new(" 🔐 CipherNest - Hybrid Encryption ")
                    .style(Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD))
                    .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::Magenta)));
                f.render_widget(title, chunks[0]);
                
                // Render current screen
                match self.current_screen {
                    Screen::Login => self.login_screen.render(f, chunks[1]),
                    Screen::Browser => self.browser_screen.render(f, chunks[1]),
                    Screen::KeyManager => self.key_manager_screen.render(f, chunks[1]),
                    Screen::Settings => self.settings_screen.render(f, chunks[1]),
                    Screen::Status => self.status_screen.render(f, chunks[1]),
                    Screen::Quit => {}
                }
            })?;

            // Handle events
            if event::poll(Duration::from_millis(50))? {
                match event::read()? {
                    Event::Key(key) => self.handle_key(key).await?,
                    Event::Paste(text) => {
                        // Pasted text goes to the login fields (other screens ignore it)
                        if self.current_screen == Screen::Login {
                            self.login_screen.handle_paste(text);
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    async fn handle_key(&mut self, key: KeyEvent) -> Result<()> {
        // Global keys - only Ctrl+C always quits
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.running = false;
            return Ok(());
        }

        // Screen-specific keys (including 'q' to quit from Browser, 'l' to lock)
        let next_screen = match self.current_screen {
            Screen::Login => self.login_screen.handle_key(key).await?,
            Screen::Browser => self.browser_screen.handle_key(key).await?,
            Screen::KeyManager => self.key_manager_screen.handle_key(key).await?,
            Screen::Settings => self.settings_screen.handle_key(key).await?,
            Screen::Status => self.status_screen.handle_key(key).await?,
            Screen::Quit => None,
        };

        if let Some(screen) = next_screen {
            if screen == Screen::Quit {
                self.running = false;
                return Ok(());
            }
            self.current_screen = screen;
            // Refresh browser on entry: name maps require an unlocked
            // session, so entries loaded at startup (pre-login) are stale.
            if screen == Screen::Browser {
                self.browser_screen.refresh_sync();
            }
        }

        // After video playback the alternate screen was re-entered and
        // ratatui's buffer diff is stale: force a full redraw.
        if self.browser_screen.needs_redraw {
            self.browser_screen.needs_redraw = false;
            self.terminal.clear()?;
        }

        Ok(())
    }

    async fn lock_session(&mut self) {
        if let Ok(mgr) = self.session_mgr.lock() {
            mgr.lock();
        }
    }
}