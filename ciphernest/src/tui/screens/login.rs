use crate::crypto::SessionManager;
use crate::tui::screens::{Screen, ScreenImpl};
use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
    Frame,
};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub struct LoginScreen {
    session_mgr: Arc<Mutex<SessionManager>>,
    key_path: String,
    passphrase: String,
    focused_field: usize, // 0 = key path, 1 = passphrase
    error_msg: Option<String>,
    default_key_path: PathBuf,
}

impl LoginScreen {
    pub fn new(session_mgr: Arc<Mutex<SessionManager>>, key_path: Option<PathBuf>) -> Self {
        let default_key_path = key_path.unwrap_or_else(crate::default_key_path_buf);

        Self {
            session_mgr,
            // Start empty so typing/pasting a path doesn't append to the
            // default; attempt_login falls back to default_key_path.
            key_path: String::new(),
            passphrase: String::new(),
            focused_field: 0,
            error_msg: None,
            default_key_path,
        }
    }

    pub fn render(&mut self, f: &mut Frame, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),  // Title
                Constraint::Length(5),  // Key path
                Constraint::Length(5),  // Passphrase
                Constraint::Length(2),  // Hint
                Constraint::Min(0),     // Error
            ])
            .split(area);

        // Title
        let title = Paragraph::new(" 🔐 Login - Enter Key Path & Passphrase ")
            .style(Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD))
            .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::Magenta)));
        f.render_widget(title, chunks[0]);

        // Key path input
        let key_style = if self.focused_field == 0 {
            Style::default().fg(Color::Yellow)
        } else {
            Style::default().fg(Color::Gray)
        };
        
        let key_label = "Key Path: ";
        let key_display = if self.key_path.is_empty() {
            format!("{} (default: {})", key_label, self.default_key_path.display())
        } else {
            format!("{}{}", key_label, self.key_path)
        };
        
        let key_paragraph = Paragraph::new(key_display)
            .wrap(Wrap { trim: false })
            .style(key_style)
            .block(Block::default()
                .borders(Borders::ALL)
                .border_style(if self.focused_field == 0 { Style::default().fg(Color::Yellow) } else { Style::default().fg(Color::Gray) })
                .title(" Key Path "));
        f.render_widget(key_paragraph, chunks[1]);

        // Passphrase input
        let pass_style = if self.focused_field == 1 {
            Style::default().fg(Color::Yellow)
        } else {
            Style::default().fg(Color::Gray)
        };
        
        let pass_display = if self.passphrase.is_empty() {
            "Passphrase: (empty for none)".to_string()
        } else {
            format!("Passphrase: {}", "*".repeat(self.passphrase.len()))
        };
        
        let pass_paragraph = Paragraph::new(pass_display)
            .wrap(Wrap { trim: false })
            .style(pass_style)
            .block(Block::default()
                .borders(Borders::ALL)
                .border_style(if self.focused_field == 1 { Style::default().fg(Color::Yellow) } else { Style::default().fg(Color::Gray) })
                .title(" Passphrase "));
        f.render_widget(pass_paragraph, chunks[2]);

        // Hint
        let hint = Paragraph::new("Tab/↑↓: switch fields  •  Enter: login  •  Esc/Ctrl+C: quit")
            .style(Style::default().fg(Color::DarkGray));
        f.render_widget(hint, chunks[3]);

        // Error
        if let Some(err) = &self.error_msg {
            let error = Paragraph::new(format!("Error: {}", err))
                .style(Style::default().fg(Color::Red))
                .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::Red)));
            f.render_widget(error, chunks[4]);
        }
    }

    /// Append pasted text to the focused field. Uses the first line only
    /// (paths and passphrases are single-line values).
    pub fn handle_paste(&mut self, text: String) {
        let pasted = text
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if pasted.is_empty() {
            return;
        }
        if self.focused_field == 0 {
            self.key_path.push_str(&pasted);
        } else {
            self.passphrase.push_str(&pasted);
        }
        self.error_msg = None;
    }

    pub async fn handle_key(&mut self, key: KeyEvent) -> Result<Option<Screen>> {
        match key.code {
            // NOTE: no Char('j')/Char('k') here — printable characters must
            // always type into the focused text field (paths contain j/k).
            KeyCode::Tab | KeyCode::Down => {
                self.focused_field = (self.focused_field + 1) % 2;
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.focused_field = (self.focused_field + 1) % 2;
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                if self.focused_field == 0 {
                    self.key_path.clear();
                } else {
                    self.passphrase.clear();
                }
                self.error_msg = None;
            }
            KeyCode::Enter => {
                if self.focused_field == 0 {
                    self.focused_field = 1;
                } else {
                    return self.attempt_login().await;
                }
            }
            KeyCode::Esc => {
                return Ok(Some(Screen::Quit));
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                return Ok(Some(Screen::Quit));
            }
            KeyCode::Backspace => {
                if self.focused_field == 0 {
                    self.key_path.pop();
                } else {
                    self.passphrase.pop();
                }
                self.error_msg = None;
            }
            KeyCode::Char(c) => {
                if self.focused_field == 0 {
                    self.key_path.push(c);
                } else {
                    self.passphrase.push(c);
                }
                self.error_msg = None;
            }
            _ => {}
        }
        Ok(None)
    }

    async fn attempt_login(&mut self) -> Result<Option<Screen>> {
        let key_path = if self.key_path.is_empty() {
            self.default_key_path.clone()
        } else {
            PathBuf::from(&self.key_path)
        };

        if !key_path.exists() {
            self.error_msg = Some(format!("Key file not found: {}", key_path.display()));
            return Ok(None);
        }

        let mut mgr = self.session_mgr.lock().unwrap();
        let unlock_result = mgr.unlock(&key_path, &self.passphrase).await;
        drop(mgr);
        // Clear the passphrase buffer after every attempt (best effort:
        // String::clear does not wipe all previous heap copies).
        self.passphrase.clear();
        self.passphrase.shrink_to_fit();
        if let Err(e) = unlock_result {
            self.error_msg = Some(e.to_string());
            return Ok(None);
        }

        Ok(Some(Screen::Browser))
    }
}