use crate::crypto::SessionManager;
use crate::tui::screens::{Screen, ScreenImpl};
use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph},
    Frame,
};
use std::sync::{Arc, Mutex};

pub struct KeyManagerScreen {
    session_mgr: Arc<Mutex<SessionManager>>,
    list_state: ListState,
}

impl KeyManagerScreen {
    pub fn new() -> Self {
        Self {
            session_mgr: Arc::new(Mutex::new(SessionManager::new())),
            list_state: ListState::default(),
        }
    }

    pub fn render(&mut self, f: &mut Frame, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(0),
                Constraint::Length(2),
            ])
            .split(area);

        let title = Paragraph::new(" 🔑 Key Manager ")
            .style(Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD))
            .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::Magenta)));
        f.render_widget(title, chunks[0]);

        let items = vec![
            ListItem::new("Generate new RSA key pair"),
            ListItem::new("Change key passphrase"),
            ListItem::new("Export public key"),
            ListItem::new("Import key"),
            ListItem::new("Delete key"),
        ];

        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::Cyan)))
            .highlight_style(Style::default().bg(Color::Blue).fg(Color::Black).add_modifier(Modifier::BOLD))
            .highlight_symbol("▶ ");

        f.render_stateful_widget(list, chunks[1], &mut self.list_state);

        let help = Paragraph::new("↑↓: navigate  Enter: select  Esc/b: back  q: quit")
            .style(Style::default().fg(Color::DarkGray))
            .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::DarkGray)));
        f.render_widget(help, chunks[2]);
    }

    pub async fn handle_key(&mut self, key: KeyEvent) -> Result<Option<Screen>> {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                let i = self.list_state.selected().unwrap_or(0);
                if i > 0 {
                    self.list_state.select(Some(i - 1));
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                let i = self.list_state.selected().unwrap_or(0);
                if i < 4 {
                    self.list_state.select(Some(i + 1));
                }
            }
            KeyCode::Enter => {
                // TODO: Implement key management actions
            }
            KeyCode::Esc | KeyCode::Char('b') | KeyCode::Char('B') => {
                return Ok(Some(Screen::Browser));
            }
            KeyCode::Char('q') | KeyCode::Char('Q') => {
                return Ok(Some(Screen::Quit));
            }
            _ => {}
        }
        Ok(None)
    }
}