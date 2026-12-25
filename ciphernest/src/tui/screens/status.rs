use crate::crypto::SessionManager;
use crate::tui::screens::{Screen, ScreenImpl};
use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
    Frame,
};
use std::sync::{Arc, Mutex};

pub struct StatusScreen {
    session_mgr: Arc<Mutex<SessionManager>>,
}

impl StatusScreen {
    pub fn new() -> Self {
        Self {
            session_mgr: Arc::new(Mutex::new(SessionManager::new())),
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

        let title = Paragraph::new(" 📊 Session Status ")
            .style(Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD))
            .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::Magenta)));
        f.render_widget(title, chunks[0]);

        let is_unlocked = self.session_mgr.lock().unwrap().is_unlocked();
        
        let status_text = if is_unlocked {
            vec![
                Line::from(""),
                Line::from(vec![
                    Span::styled("Status: ", Style::default().fg(Color::Gray)),
                    Span::styled("UNLOCKED 🔓", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
                ]),
                Line::from(""),
                Line::from(vec![
                    Span::styled("Idle timeout: ", Style::default().fg(Color::Gray)),
                    Span::styled("15 minutes", Style::default().fg(Color::White)),
                ]),
                Line::from(vec![
                    Span::styled("Absolute timeout: ", Style::default().fg(Color::Gray)),
                    Span::styled("8 hours", Style::default().fg(Color::White)),
                ]),
            ]
        } else {
            vec![
                Line::from(""),
                Line::from(vec![
                    Span::styled("Status: ", Style::default().fg(Color::Gray)),
                    Span::styled("LOCKED 🔒", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
                ]),
                Line::from(""),
                Line::from("No active session"),
            ]
        };

        let status = Paragraph::new(status_text)
            .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::Cyan)));
        f.render_widget(status, chunks[1]);

        let help = Paragraph::new("Esc/b: back  q: quit")
            .style(Style::default().fg(Color::DarkGray))
            .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::DarkGray)));
        f.render_widget(help, chunks[2]);
    }

    pub async fn handle_key(&mut self, key: KeyEvent) -> Result<Option<Screen>> {
        match key.code {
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