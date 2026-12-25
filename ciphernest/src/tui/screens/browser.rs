use crate::crypto::SessionManager;
use crate::tui::screens::{Screen, ScreenImpl};
use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use crossterm::terminal;
use ciphernest::session::Session;
use ciphernest::crypto::{encrypt_file_streaming, decrypt_file_streaming, PublicKey, PrivateKey};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph},
    Frame,
};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::task;

#[derive(Debug, Clone)]
struct FileEntry {
    path: PathBuf,
    is_dir: bool,
    is_encrypted: bool,
    is_video: bool,
    display_name: String,
}

pub struct BrowserScreen {
    session_mgr: Arc<Mutex<SessionManager>>,
    current_path: PathBuf,
    entries: Vec<FileEntry>,
    list_state: ListState,
    /// hashed basename -> original basename (for files)
    rename_map: HashMap<String, String>,
    /// hashed directory component name -> original component
    dir_name_map: HashMap<String, String>,
    /// hashed directory stem (no extension) -> original component
    dir_stem_map: HashMap<String, String>,
    show_hidden: bool,
    error_msg: Option<String>,
    status_msg: Option<String>,
    /// Set when playback suspends/resumes the TUI: the app must force a
    /// full redraw (ratatui's buffer diff assumes the old frame is still
    /// on screen after re-entering the alternate screen).
    pub needs_redraw: bool,
}

impl BrowserScreen {
    pub fn new(session_mgr: Arc<Mutex<SessionManager>>, start_path: Option<PathBuf>) -> Self {
        let start_path = start_path
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let start_path = std::path::absolute(&start_path).unwrap_or(start_path);

        let mut browser = Self {
            session_mgr,
            current_path: start_path,
            entries: Vec::new(),
            list_state: ListState::default(),
            rename_map: HashMap::new(),
            dir_name_map: HashMap::new(),
            dir_stem_map: HashMap::new(),
            show_hidden: false,
            error_msg: None,
            status_msg: None,
            needs_redraw: false,
        };
        // Load entries immediately
        browser.refresh_sync();
        browser
    }

    pub fn render(&mut self, f: &mut Frame, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),  // Path bar
                Constraint::Min(0),     // File list
                Constraint::Length(2),  // Status/Help
            ])
            .split(area);

        // Current path (resolve hashed folder names when browsing inside an encrypted vault)
        let path_text = format!(" 📁 {}", self.resolved_display_path());
        let path_bar = Paragraph::new(path_text)
            .style(Style::default().fg(Color::Cyan))
            .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::Cyan)));
        f.render_widget(path_bar, chunks[0]);

        // File list
        let items: Vec<ListItem> = self.entries.iter().map(|e| {
            // Two-icon scheme: base icon by type, plus a second 🔒 icon
            // (yellow) whenever the entry is encrypted.
            let base_icon = if e.is_dir {
                "📁 "
            } else if e.is_video {
                "🎬 "
            } else {
                "📄 "
            };

            let style = if e.is_encrypted {
                Style::default().fg(Color::Yellow)
            } else if e.is_video {
                Style::default().fg(Color::Green)
            } else if e.is_dir {
                Style::default().fg(Color::Blue)
            } else {
                Style::default()
            };

            let mut spans = vec![Span::styled(base_icon, style)];
            if e.is_encrypted {
                spans.push(Span::styled("🔒 ", Style::default().fg(Color::Yellow)));
            }
            spans.push(Span::styled(&e.display_name, style));

            ListItem::new(Line::from(spans))
        }).collect();

        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::Magenta)))
            .highlight_style(Style::default().bg(Color::Blue).fg(Color::Black).add_modifier(Modifier::BOLD))
            .highlight_symbol("▶ ");

        f.render_stateful_widget(list, chunks[1], &mut self.list_state);

        // Status/Help bar
        let help = if let Some(err) = &self.error_msg {
            Line::from(vec![Span::styled(format!("Error: {}", err), Style::default().fg(Color::Red))])
        } else if let Some(status) = &self.status_msg {
            Line::from(vec![Span::styled(status, Style::default().fg(Color::Green))])
        } else {
            Line::from(vec![
                Span::styled("↑↓/jk: navigate  ", Style::default().fg(Color::DarkGray)),
                Span::styled("Enter: open/play  ", Style::default().fg(Color::DarkGray)),
                Span::styled("e: encrypt  ", Style::default().fg(Color::Yellow)),
                Span::styled("d: decrypt  ", Style::default().fg(Color::Green)),
                Span::styled("r: refresh  ", Style::default().fg(Color::DarkGray)),
                Span::styled("b/←: back  ", Style::default().fg(Color::DarkGray)),
                Span::styled(".: hidden  ", Style::default().fg(Color::DarkGray)),
                Span::styled("K: key mgr  ", Style::default().fg(Color::DarkGray)),
                Span::styled("s: settings  ", Style::default().fg(Color::DarkGray)),
                Span::styled("l: lock  ", Style::default().fg(Color::Red)),
                Span::styled("q: quit  ", Style::default().fg(Color::DarkGray)),
                Span::styled("🔒 = encrypted", Style::default().fg(Color::Yellow)),
            ])
        };
        
        let help_widget = Paragraph::new(help)
            .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::DarkGray)));
        f.render_widget(help_widget, chunks[2]);
    }

    pub async fn handle_key(&mut self, key: KeyEvent) -> Result<Option<Screen>> {
        // Clear error/status on new input
        self.error_msg = None;
        self.status_msg = None;

        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.select_previous();
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.select_next();
            }
            KeyCode::Enter => {
                self.open_selected().await?;
            }
            KeyCode::Right => {
                if self.selected_is_dir() {
                    self.open_selected().await?;
                }
            }
            KeyCode::Char('e') | KeyCode::Char('E') => {
                self.encrypt_selected().await?;
            }
            KeyCode::Char('d') | KeyCode::Char('D') => {
                self.decrypt_selected().await?;
            }
            KeyCode::Char('r') | KeyCode::Char('R') => {
                self.refresh().await;
            }
            KeyCode::Char('.') => {
                self.show_hidden = !self.show_hidden;
                self.refresh_sync();
                self.status_msg = Some(if self.show_hidden {
                    "Hidden entries: shown".to_string()
                } else {
                    "Hidden entries: hidden".to_string()
                });
            }
            KeyCode::Char('b') | KeyCode::Char('B') | KeyCode::Backspace | KeyCode::Left => {
                self.go_up();
            }
            KeyCode::Char('K') => {
                return Ok(Some(Screen::KeyManager));
            }
            KeyCode::Char('s') | KeyCode::Char('S') => {
                return Ok(Some(Screen::Settings));
            }
            KeyCode::Char('l') | KeyCode::Char('L') => {
                // Genuinely lock: drop keys/DB, not just change screen
                self.session_mgr.lock().unwrap().lock();
                return Ok(Some(Screen::Login));
            }
            KeyCode::Char('q') | KeyCode::Char('Q') => {
                return Ok(Some(Screen::Quit));
            }
            _ => {}
        }
        Ok(None)
    }

    fn select_next(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        let i = self.list_state.selected().unwrap_or(0);
        if i + 1 < self.entries.len() {
            self.list_state.select(Some(i + 1));
        }
    }

    fn select_previous(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        let i = self.list_state.selected().unwrap_or(0);
        if i > 0 {
            self.list_state.select(Some(i - 1));
        }
    }

    fn selected_is_dir(&self) -> bool {
        self.list_state
            .selected()
            .and_then(|idx| self.entries.get(idx))
            .map(|e| e.is_dir)
            .unwrap_or(false)
    }

    fn go_up(&mut self) {
        if self.current_path != Path::new("/") {
            if let Some(parent) = self.current_path.parent() {
                if !parent.as_os_str().is_empty() {
                    self.current_path = parent.to_path_buf();
                    self.refresh_sync();
                }
            }
        }
    }

    pub fn refresh_sync(&mut self) {
        self.load_name_maps();
        self.load_entries();
    }

    async fn refresh(&mut self) {
        self.refresh_sync();
        self.status_msg = Some("Refreshed".to_string());
    }

    fn record_dir_component(&mut self, stored_comp: &str, original_comp: &str) {
        self.dir_name_map
            .entry(stored_comp.to_string())
            .or_insert_with(|| original_comp.to_string());
        if let Some(stem) = hashed_component_stem(stored_comp) {
            self.dir_stem_map
                .entry(stem.to_string())
                .or_insert_with(|| original_comp.to_string());
        }
    }

    fn record_mapping_pair(
        &mut self,
        stored_rel: &str,
        original_rel: &str,
        target_rel_dir: Option<&str>,
    ) {
        let stored_parts: Vec<&str> = stored_rel.split('/').filter(|s| !s.is_empty()).collect();
        let original_parts: Vec<&str> = original_rel.split('/').filter(|s| !s.is_empty()).collect();
        if stored_parts.len() == original_parts.len() && stored_parts.len() > 1 {
            for (stored_comp, original_comp) in stored_parts[..stored_parts.len() - 1]
                .iter()
                .zip(original_parts[..original_parts.len() - 1].iter())
            {
                self.record_dir_component(stored_comp, original_comp);
            }
        }
        if let (Some(stored_base), Some(original_base)) = (stored_parts.last(), original_parts.last())
        {
            let stored_parent = if stored_parts.len() > 1 {
                stored_parts[..stored_parts.len() - 1].join("/")
            } else {
                String::new()
            };
            match target_rel_dir {
                Some(rel) if stored_parent == rel => {
                    self.rename_map
                        .entry((*stored_base).to_string())
                        .or_insert_with(|| (*original_base).to_string());
                }
                Some(_) => {}
                None => {
                    self.rename_map
                        .entry((*stored_base).to_string())
                        .or_insert_with(|| (*original_base).to_string());
                }
            }
        }
    }

    fn resolve_dir_name(&self, disk_name: &str) -> Option<String> {
        if let Some(orig) = self.dir_name_map.get(disk_name) {
            return Some(orig.clone());
        }
        hashed_component_stem(disk_name).and_then(|stem| self.dir_stem_map.get(stem).cloned())
    }

    fn resolved_display_path(&self) -> String {
        use std::path::Component;
        let mut out = PathBuf::new();
        for comp in self.current_path.components() {
            match comp {
                Component::Normal(os) => {
                    let s = os.to_string_lossy();
                    if let Some(orig) = self.resolve_dir_name(&s) {
                        out.push(orig);
                    } else {
                        out.push(os);
                    }
                }
                other => out.push(other.as_os_str()),
            }
        }
        out.display().to_string()
    }

    /// Load stored-name -> original-name mappings from the SQLCipher DB.
    /// Scopes to matching ancestor vaults first (including directory nodes for
    /// empty subfolders), then falls back to global DB entries so moved
    /// folders/files still resolve. Legacy plaintext map files are read only as
    /// a final fallback (never written).
    fn load_name_maps(&mut self) {
        self.rename_map.clear();
        self.dir_name_map.clear();
        self.dir_stem_map.clear();

        let db_and_fp = {
            let session_mgr = self.session_mgr.lock().unwrap();
            let session_arc = session_mgr.get_session();
            let session_guard = session_arc.lock().unwrap();
            session_guard.as_ref().and_then(|s| {
                match (s.database(), s.key_fingerprint()) {
                    (Some(db), Some(fp)) => Some((db, fp)),
                    _ => None,
                }
            })
        };

        if let Some((db, fingerprint)) = db_and_fp {
            // 1. Vault-scoped resolution for current_path (or its ancestor vault root).
            let current_canon = fs::canonicalize(&self.current_path).ok();
            let mut matched_vaults: Vec<(usize, String, ciphernest::db::metadata::VaultRecord)> =
                Vec::new();
            if let Ok(vaults) = db.get_recent_vaults(&fingerprint, 500) {
                for vault in vaults {
                    if vault.status != "complete" && vault.status != "encrypting" {
                        continue;
                    }
                    if let Some((depth, rel_dir)) =
                        match_vault_rel_dir(&self.current_path, current_canon.as_deref(), &vault.root_path)
                    {
                        matched_vaults.push((depth, rel_dir, vault));
                    }
                }
            }
            // Most specific vault root first (single-file/sub-vault overrides ancestor);
            // within the same depth, get_recent_vaults already ordered newest first.
            matched_vaults.sort_by(|a, b| b.0.cmp(&a.0));

            let mut vault_records_cache = Vec::with_capacity(matched_vaults.len());
            for (_depth, rel_dir, vault) in matched_vaults {
                if let Ok(mut files) = db.get_encrypted_files_by_vault(vault.id) {
                    files.sort_by(|a, b| b.encrypted_at.cmp(&a.encrypted_at).then(b.id.cmp(&a.id)));
                    for rec in &files {
                        if rec.state == "encrypted" {
                            self.record_mapping_pair(
                                &rec.stored_name,
                                &rec.stored_rel_path,
                                Some(&rel_dir),
                            );
                        }
                    }
                    vault_records_cache.push(files);
                }
                if let Ok(dir_names) = db.get_dir_names_for_vault(vault.id) {
                    for dir_name in dir_names {
                        self.dir_stem_map
                            .entry(ciphernest::fs::hash_name_stem(&dir_name))
                            .or_insert(dir_name);
                    }
                }
            }
            // Fallback within matched vaults for files moved between subfolders of the same vault.
            for files in vault_records_cache {
                for rec in files {
                    if rec.state == "encrypted" {
                        self.record_mapping_pair(&rec.stored_name, &rec.stored_rel_path, None);
                    }
                }
            }

            // 2. Global fallback across all vaults for moved vaults/files and empty dirs.
            if let Ok(map) = db.get_encrypted_name_map(&fingerprint) {
                for (stored_rel, original_rel) in &map {
                    self.record_mapping_pair(stored_rel, original_rel, None);
                }
            }
            if let Ok(dir_names) = db.get_all_dir_names(&fingerprint) {
                for dir_name in dir_names {
                    self.dir_stem_map
                        .entry(ciphernest::fs::hash_name_stem(&dir_name))
                        .or_insert(dir_name);
                }
            }
        }

        // Legacy fallback: plaintext map files written by older versions.
        for map_name in [".ciphernest_map", ".xyris_map"] {
            let map_path = self.current_path.join(map_name);
            if let Ok(data) = fs::read_to_string(map_path) {
                if let Ok(map) = serde_json::from_str::<HashMap<String, String>>(&data) {
                    for (k, v) in map {
                        self.rename_map.entry(k).or_insert(v);
                    }
                    break;
                }
            }
        }
    }

    fn load_entries(&mut self) {
        self.entries.clear();
        
        // Add parent entry
        if self.current_path != Path::new("/") {
            if let Some(parent) = self.current_path.parent() {
                if !parent.as_os_str().is_empty() {
                    self.entries.push(FileEntry {
                        path: parent.to_path_buf(),
                        is_dir: true,
                        is_encrypted: false,
                        is_video: false,
                        display_name: "..".to_string(),
                    });
                }
            }
        }

        match fs::read_dir(&self.current_path) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let name = entry.file_name().to_string_lossy().to_string();

                    // Skip hidden entries unless toggled on (hashed encrypted names
                    // on disk don't start with '.' so encrypted hidden folders still show).
                    if !self.show_hidden && name.starts_with('.') {
                        continue;
                    }

                    // Use path.is_dir() so symlinked subfolders are followed and openable.
                    let is_dir = path.is_dir();

                    if is_dir {
                        let resolved = self.resolve_dir_name(&name);
                        let is_encrypted = resolved.is_some();
                        let display_name = resolved.unwrap_or(name);
                        self.entries.push(FileEntry {
                            path,
                            is_dir: true,
                            is_encrypted,
                            is_video: false,
                            display_name,
                        });
                    } else {
                        let ext = path.extension()
                            .and_then(|e| e.to_str())
                            .map(|e| e.to_lowercase())
                            .unwrap_or_default();

                        // Extension-agnostic detection: DB rename-map membership
                        // first (covers custom --extension), then magic bytes,
                        // then legacy default suffixes.
                        let in_db_map = self.rename_map.contains_key(&name);
                        let is_encrypted = in_db_map
                            || name.ends_with(".ciphernest")
                            || name.ends_with(".xyris")
                            || ciphernest::crypto::is_xyris_file(&path);

                        let display_name = if is_encrypted {
                            self.rename_map.get(&name).cloned().unwrap_or_else(|| {
                                // No DB record (e.g. encrypted under another key):
                                // strip the extension so the name is at least readable.
                                match name.rsplit_once('.') {
                                    Some((stem, _)) => stem.to_string(),
                                    None => name.clone(),
                                }
                            })
                        } else {
                            name
                        };

                        // For encrypted files the on-disk extension is meaningless;
                        // detect video from the resolved original filename.
                        let is_video = if is_encrypted {
                            let orig_ext = Path::new(&display_name)
                                .extension()
                                .and_then(|e| e.to_str())
                                .map(|e| e.to_lowercase())
                                .unwrap_or_default();
                            matches!(orig_ext.as_str(), "mp4" | "mkv" | "avi" | "mov" | "webm" | "m4v")
                        } else {
                            matches!(ext.as_str(), "mp4" | "mkv" | "avi" | "mov" | "webm" | "m4v")
                        };

                        self.entries.push(FileEntry {
                            path,
                            is_dir: false,
                            is_encrypted,
                            is_video,
                            display_name,
                        });
                    }
                }
            }
            Err(e) => {
                self.error_msg = Some(format!("Cannot read directory: {}", e));
            }
        }

        // Sort: ".." pinned first, then dirs, then files
        self.entries.sort_by(|a, b| {
            match (a.display_name == "..", b.display_name == "..") {
                (true, false) => std::cmp::Ordering::Less,
                (false, true) => std::cmp::Ordering::Greater,
                _ => match (a.is_dir, b.is_dir) {
                    (true, false) => std::cmp::Ordering::Less,
                    (false, true) => std::cmp::Ordering::Greater,
                    _ => a.display_name.cmp(&b.display_name),
                },
            }
        });

        // Reset selection
        if !self.entries.is_empty() {
            self.list_state.select(Some(0));
        }
    }

    async fn open_selected(&mut self) -> Result<()> {
        let idx = self.list_state.selected().unwrap_or(0);
        if idx >= self.entries.len() {
            return Ok(());
        }

        let entry = &self.entries[idx];
        
        if entry.is_dir {
            self.current_path = entry.path.clone();
            self.refresh_sync();
            return Ok(());
        }

        // Play video or decrypt & play
        if entry.is_encrypted {
            self.decrypt_and_play(idx).await?;
        } else if entry.is_video {
            let path = entry.path.clone();
            self.play_video(&path).await?;
        }

        Ok(())
    }

    async fn decrypt_and_play(&mut self, idx: usize) -> Result<()> {
        let entry = &self.entries[idx];
        
        // display_name already holds the original filename (resolved from DB)
        let original_name = entry.display_name.clone();

        let temp_file = make_temp_playback_path(&original_name)?;
        
        // Show decrypting status
        self.status_msg = Some(format!("Decrypting: {}...", original_name));
        
        // Get private key from session
        let private_key = {
            let session_guard = self.session_mgr.lock().unwrap();
            let session = session_guard.get_session();
            let session_guard = session.lock().unwrap();
            if let Some(s) = session_guard.as_ref() {
                s.private_key()?
            } else {
                return Err(anyhow::anyhow!("Session not available"));
            }
        };
        
        let src = entry.path.clone();
        let dst = temp_file.clone();
        
        task::spawn_blocking(move || {
            let mut progress = |_, _| {};
            decrypt_file_streaming(&src, Path::new(&dst), &private_key, &mut progress)
        }).await??;
        
        // Play with mpv (suspend TUI)
        self.play_video(Path::new(&temp_file)).await?;
        
        // Cleanup temp file after playback
        let _ = fs::remove_file(&temp_file);

        Ok(())
    }

    async fn play_video(&mut self, path: &Path) -> Result<()> {
        // Suspend TUI: leave alternate screen, disable raw mode
        crossterm::execute!(io::stdout(), crossterm::terminal::LeaveAlternateScreen)?;
        crossterm::terminal::disable_raw_mode()?;

        // Run mpv with volume 20% and window at 50% size
        let status = std::process::Command::new("mpv")
            .arg("--volume=20")
            .arg("--autofit=50%")
            .arg(path)
            .status();

        // Resume TUI: enable raw mode, enter alternate screen
        crossterm::terminal::enable_raw_mode()?;
        crossterm::execute!(io::stdout(), crossterm::terminal::EnterAlternateScreen)?;
        // The alternate screen was left and re-entered: ratatui's buffer
        // diff no longer matches the terminal, force a full redraw.
        self.needs_redraw = true;

        status?;
        Ok(())
    }

    async fn encrypt_selected(&mut self) -> Result<()> {
        let idx = self.list_state.selected().unwrap_or(0);
        if idx >= self.entries.len() {
            return Ok(());
        }

        let entry = &self.entries[idx];
        
        if entry.is_dir {
            if entry.display_name != ".." {
                self.status_msg = Some("Folder encrypt is available via CLI (`ciphernest encrypt`)".to_string());
            }
            return Ok(());
        }
        if entry.is_encrypted {
            return Ok(());
        }

        // Generate hash name
        let hash = self.hash_path(&entry.path);
        let dst = entry.path.parent().unwrap().join(format!("{}.ciphernest", hash));
        
        self.status_msg = Some(format!("Encrypting: {}...", entry.display_name));

        // Encrypt via core (records the mapping in the SQLCipher DB)
        let session_arc = {
            let session_guard = self.session_mgr.lock().unwrap();
            session_guard.get_session()
        };

        let src = entry.path.clone();
        let dst_path = dst.clone();

        task::spawn_blocking(move || -> anyhow::Result<()> {
            let session_guard = session_arc.lock().unwrap();
            let session = session_guard.as_ref().ok_or_else(|| anyhow::anyhow!("Session not available"))?;
            ciphernest::fs::encrypt_single(session, &src, &dst_path, None, std::ptr::null_mut())?;
            Ok(())
        }).await??;

        // Delete original
        fs::remove_file(&entry.path)?;

        self.status_msg = Some(format!("Encrypted: {}", entry.display_name));
        self.refresh_sync();
        
        Ok(())
    }

    async fn decrypt_selected(&mut self) -> Result<()> {
        let idx = self.list_state.selected().unwrap_or(0);
        if idx >= self.entries.len() {
            return Ok(());
        }

        let entry = &self.entries[idx];

        if entry.is_dir {
            if entry.display_name != ".." {
                self.status_msg = Some("Folder decrypt is available via CLI (`ciphernest decrypt`)".to_string());
            }
            return Ok(());
        }
        if !entry.is_encrypted {
            return Ok(());
        }

        // display_name holds the original filename (resolved from DB)
        let original_name = entry.display_name.clone();
        let dst = entry.path.parent().unwrap().join(&original_name);

        self.status_msg = Some(format!("Decrypting: {}...", original_name));

        // Decrypt via core (records state in the SQLCipher DB)
        let session_arc = {
            let session_guard = self.session_mgr.lock().unwrap();
            session_guard.get_session()
        };

        let src = entry.path.clone();
        let dst_path = dst.clone();

        task::spawn_blocking(move || -> anyhow::Result<()> {
            let session_guard = session_arc.lock().unwrap();
            let session = session_guard.as_ref().ok_or_else(|| anyhow::anyhow!("Session not available"))?;
            ciphernest::fs::decrypt_single(session, &src, &dst_path, None, std::ptr::null_mut())?;
            Ok(())
        }).await??;

        // Delete encrypted
        fs::remove_file(&entry.path)?;

        self.status_msg = Some(format!("Decrypted: {}", original_name));
        self.refresh_sync();
        
        Ok(())
    }

    fn hash_path(&self, path: &Path) -> String {
        use sha2::{Sha256, Digest};
        let mut hasher = Sha256::new();
        hasher.update(path.to_string_lossy().as_bytes());
        let result = hasher.finalize();
        hex::encode(result)[..16].to_string()
    }
}

/// Create a fresh, exclusively-owned temp file for decrypted playback:
/// unpredictable name (time + pid), O_EXCL, 0600 on Unix. The caller
/// decrypts into it (truncate) and deletes it after playback.
fn make_temp_playback_path(original_name: &str) -> Result<PathBuf> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let safe_name: String = Path::new(original_name)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "video".to_string());
    for _ in 0..16 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = std::env::temp_dir().join(format!(
            "ciphernest_{}_{}_{}",
            std::process::id(),
            nanos,
            safe_name
        ));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(_file) => return Ok(candidate),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(anyhow::anyhow!("could not create temp playback file"))
}

/// Extract the hex stem when `component` has `<1..16 lowercase hex>.<ext>` shape,
/// matching `ciphernest::fs::hash_name_stem` output without false-matching
/// ordinary unencrypted folder names.
fn hashed_component_stem(component: &str) -> Option<&str> {
    let (stem, _ext) = component.rsplit_once('.')?;
    if !stem.is_empty()
        && stem.len() <= 16
        && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Some(stem)
    } else {
        None
    }
}

/// If `current_path` (or `current_canon`) is equal to or inside `vault_root_str`,
/// return `(root_component_count, relative_dir_with_forward_slashes)`.
fn match_vault_rel_dir(
    current_path: &Path,
    current_canon: Option<&Path>,
    vault_root_str: &str,
) -> Option<(usize, String)> {
    let trimmed = if vault_root_str == "/" {
        "/"
    } else {
        vault_root_str.trim_end_matches('/')
    };
    if trimmed.is_empty() {
        return None;
    }
    let root_path = Path::new(trimmed);
    if let Ok(rel) = current_path.strip_prefix(root_path) {
        return Some((root_path.components().count(), rel_to_slash(rel)));
    }
    if let (Some(cur_c), Ok(root_c)) = (current_canon, fs::canonicalize(root_path)) {
        if let Ok(rel) = cur_c.strip_prefix(&root_c) {
            return Some((root_c.components().count(), rel_to_slash(rel)));
        }
    }
    None
}

fn rel_to_slash(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciphernest::crypto::keys::{generate_rsa_keypair, save_private_key_pem};
    use ciphernest::fs::{decrypt_folder_rust, encrypt_folder_rust, hash_name_stem};

    fn test_temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ciphernest-browser-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn browser_resolves_nested_empty_symlink_hidden_and_cross_vault_subfolders() {
        let root = test_temp_dir("subfolders");
        let key_path = root.join("key.pem");
        let (priv_key, pub_key) = generate_rsa_keypair(2048).unwrap();
        save_private_key_pem(&priv_key, &key_path, Some("pw")).unwrap();

        let vault_a = root.join("vault_a");
        let vault_b = root.join("vault_b");
        fs::create_dir_all(vault_a.join("movies/action")).unwrap();
        fs::create_dir_all(vault_a.join("empty_parent/empty_child")).unwrap();
        fs::write(vault_a.join("movies/action/clip.mp4"), b"video").unwrap();

        // Identical structure in vault_b that gets decrypted afterwards (cross-vault poisoning check).
        fs::create_dir_all(vault_b.join("movies/action")).unwrap();
        fs::write(vault_b.join("movies/action/clip.mp4"), b"other").unwrap();

        let mut mgr = SessionManager::new();
        mgr.unlock(&key_path, "pw").await.unwrap();
        let (fp, db) = {
            let arc = mgr.get_session();
            let guard = arc.lock().unwrap();
            let s = guard.as_ref().unwrap();
            (s.key_fingerprint().unwrap(), s.database().unwrap())
        };

        encrypt_folder_rust(&pub_key, &fp, &db, &vault_a, &vault_a, "vault", |_, _, _| {}, None)
            .unwrap();
        encrypt_folder_rust(&pub_key, &fp, &db, &vault_b, &vault_b, "vault", |_, _, _| {}, None)
            .unwrap();
        decrypt_folder_rust(&priv_key, &fp, &db, &vault_b, &vault_b, "vault", |_, _, _| {}, None)
            .unwrap();

        // Also create an unencrypted hidden subfolder and a symlinked subfolder in vault_a.
        let target_dir = root.join("external_target");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("inside.txt"), b"x").unwrap();
        fs::create_dir_all(vault_a.join(".hidden_sub")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target_dir, vault_a.join("linked_sub")).unwrap();

        let mgr_arc = Arc::new(Mutex::new(mgr));
        let mut browser = BrowserScreen::new(mgr_arc, Some(vault_a.clone()));
        browser.refresh_sync();

        // Encrypted non-empty & empty subfolders resolve even with custom extension and decrypted vault_b.
        let names: Vec<&str> = browser.entries.iter().map(|e| e.display_name.as_str()).collect();
        assert!(names.contains(&"movies"), "expected movies in {:?}", names);
        assert!(names.contains(&"empty_parent"), "expected empty_parent in {:?}", names);
        assert!(!names.contains(&".hidden_sub"));
        #[cfg(unix)]
        {
            let linked = browser.entries.iter().find(|e| e.display_name == "linked_sub").unwrap();
            assert!(linked.is_dir, "symlinked subfolder must be recognized as dir");
        }

        // Hidden subfolder becomes visible when toggled on.
        browser.show_hidden = true;
        browser.refresh_sync();
        assert!(browser.entries.iter().any(|e| e.display_name == ".hidden_sub" && e.is_dir));

        // Navigate into encrypted nested empty subfolder and verify resolved path bar.
        let empty_parent_disk = vault_a.join(format!("{}.vault", hash_name_stem("empty_parent")));
        browser.current_path = empty_parent_disk;
        browser.refresh_sync();
        assert!(browser
            .entries
            .iter()
            .any(|e| e.display_name == "empty_child" && e.is_dir && e.is_encrypted));
        assert!(browser.resolved_display_path().ends_with("/vault_a/empty_parent"));

        // Navigate into encrypted movies/action and verify resolved file inside subfolder.
        browser.current_path = vault_a
            .join(format!("{}.vault", hash_name_stem("movies")))
            .join(format!("{}.vault", hash_name_stem("action")));
        browser.refresh_sync();
        let clip = browser.entries.iter().find(|e| e.display_name == "clip.mp4").unwrap();
        assert!(clip.is_encrypted && clip.is_video);
        assert!(browser.resolved_display_path().ends_with("/vault_a/movies/action"));

        let _ = fs::remove_dir_all(&root);
    }
}