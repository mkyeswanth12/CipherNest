package tui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"xyris-app/core"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

type FileEntry struct {
	OriginalPath string
	EncryptedPath string
	IsEncrypted bool
	IsDir bool
	IsVideo bool
}

type App struct {
	app         *tview.Application
	sessionMgr  *core.SessionManager
	pages       *tview.Pages
	loginForm   *tview.Form
	fileList    *tview.List
	currentPath string
	files       map[string]*FileEntry
}

func NewApp(sessionMgr *core.SessionManager) *App {
	videosDir := "/home/xyris-brain/Desktop/videos"
	a := &App{
		app:        tview.NewApplication(),
		sessionMgr: sessionMgr,
		pages:      tview.NewPages(),
		currentPath: videosDir,
		files:      make(map[string]*FileEntry),
	}
	a.setupLogin()
	a.setupBrowser()
	a.pages.AddAndSwitchToPage("login", a.loginForm, true)
	return a
}

func (a *App) setupLogin() {
	defaultKeyPath := "/home/xyris-brain/Documents/Xyris-Brain/xyris/xyris_rsa_key"

	a.loginForm = tview.NewForm().
		AddInputField("Key Path", defaultKeyPath, 60, nil, nil).
		AddPasswordField("Passphrase", "testpassphrase", 60, '*', nil).
		AddButton("Login", a.attemptLogin).
		AddButton("Quit", func() { a.app.Stop() })

	a.loginForm.SetBorder(true).
		SetTitle(" 🔐 Xyris - Hybrid Encryption ").
		SetTitleAlign(tview.AlignLeft)
}

func (a *App) attemptLogin() {
	keyPath := a.loginForm.GetFormItemByLabel("Key Path").(*tview.InputField).GetText()
	passphrase := a.loginForm.GetFormItemByLabel("Passphrase").(*tview.InputField).GetText()

	if keyPath == "" {
		a.showError("Key path required")
		return
	}

	err := a.sessionMgr.Unlock(keyPath, passphrase)
	if err != nil {
		a.showError(err.Error())
		return
	}

	a.refreshBrowser()
	a.pages.SwitchToPage("browser")
}

func (a *App) showError(msg string) {
	modal := tview.NewModal().
		SetText("Error: " + msg).
		AddButtons([]string{"OK"}).
		SetDoneFunc(func(buttonIndex int, buttonLabel string) {
			a.pages.RemovePage("error")
		})
	a.pages.AddPage("error", modal, false, true)
}

func (a *App) setupBrowser() {
	// Use a list view instead of tree view for better visibility
	a.fileList = tview.NewList()
	a.fileList.SetMainTextColor(tcell.ColorWhite)
	a.fileList.SetSelectedTextColor(tcell.ColorBlack)
	a.fileList.SetSelectedBackgroundColor(tcell.ColorBlue)
	a.fileList.ShowSecondaryText(false)
	
	a.loadDirectory(a.currentPath)

	a.fileList.SetSelectedFunc(func(index int, mainText, secondaryText string, shortcut rune) {
		a.onFileSelectedFromList(index)
	})

	// Add key bindings
	a.fileList.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		switch event.Key() {
		case tcell.KeyEnter:
			index := a.fileList.GetCurrentItem()
			a.onFileSelectedFromList(index)
			return nil
		case tcell.KeyRune:
			switch event.Rune() {
			case 'q', 'Q':
				a.app.Stop()
				return nil
			case 'l', 'L':
				a.sessionMgr.Lock()
				a.pages.SwitchToPage("login")
				return nil
			case 'e', 'E':
				a.encryptSelected()
				return nil
			case 'd', 'D':
				a.decryptSelected()
				return nil
			case 'o', 'O':
				index := a.fileList.GetCurrentItem()
				a.onFileSelectedFromList(index)
				return nil
			case 'r', 'R':
				a.refreshBrowser()
				return nil
			}
		}
		return event
	})

	flex := tview.NewFlex().
		SetDirection(tview.FlexRow).
		AddItem(tview.NewTextView().
			SetText("↑/↓: navigate  Enter: play  e: encrypt  d: decrypt  o: open video  q: quit  r: refresh  l: lock  b: back").
			SetDynamicColors(true), 1, 1, false).
		AddItem(a.fileList, 0, 1, true)

	flex.SetBorder(true).
		SetTitle(" 📁 Xyris Browser ").
		SetTitleAlign(tview.AlignLeft)

	a.pages.AddPage("browser", flex, true, false)
}

func (a *App) loadDirectory(path string) {
	a.currentPath = path
	a.fileList.Clear()
	
	// Load rename map if exists
	renameMap := make(map[string]string)
	mapPath := filepath.Join(path, ".xyris_map")
	if data, err := os.ReadFile(mapPath); err == nil {
		json.Unmarshal(data, &renameMap)
	}
	
	entries, err := os.ReadDir(path)
	if err != nil {
		return
	}
	
	a.files = make(map[string]*FileEntry)
	
	// Add parent directory entry if not at root
	if path != "/" {
		a.fileList.AddItem("📁 ..", "", 0, nil)
		a.files[".."] = &FileEntry{
			OriginalPath: filepath.Dir(path),
			IsDir:        true,
		}
	}
	
	for _, e := range entries {
		// Skip hidden files and directories (except .xyris_map which we already read)
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
	
		fullPath := filepath.Join(path, e.Name())
		isVideo := false
		isRelevant := false
		displayName := e.Name()
	
		if e.IsDir() {
			// Only show directories that contain relevant files
			if a.dirHasRelevantFiles(fullPath) {
				isRelevant = true
			}
		} else {
			ext := strings.ToLower(filepath.Ext(e.Name()))
			isVideo = ext == ".mp4" || ext == ".mkv" || ext == ".avi" || ext == ".mov" || ext == ".webm" || ext == ".m4v"
			isEncrypted := strings.HasSuffix(e.Name(), ".xyris")
	
			// Show original name for encrypted files
			if isEncrypted {
				if original, ok := renameMap[e.Name()]; ok {
					displayName = original
				}
			}
	
			// Only show videos and encrypted files (what we can act on)
			if isVideo || isEncrypted {
				isRelevant = true
			}
		}
	
		if !isRelevant {
			continue
		}
	
		icon := "📁 "
		if !e.IsDir() {
			if isVideo {
				icon = "🎬 "
			} else if strings.HasSuffix(e.Name(), ".xyris") {
				icon = "🔒 "
			}
		}
	
		a.fileList.AddItem(icon+displayName, fullPath, 0, nil)
	
		a.files[fullPath] = &FileEntry{
			OriginalPath: fullPath,
			IsEncrypted:  strings.HasSuffix(e.Name(), ".xyris"),
			IsDir:        e.IsDir(),
			IsVideo:      isVideo,
		}
	}
}

func (a *App) dirHasRelevantFiles(path string) bool {
	entries, err := os.ReadDir(path)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if e.IsDir() {
			if a.dirHasRelevantFiles(filepath.Join(path, e.Name())) {
				return true
			}
		} else {
			ext := strings.ToLower(filepath.Ext(e.Name()))
			isVideo := ext == ".mp4" || ext == ".mkv" || ext == ".avi" || ext == ".mov" || ext == ".webm" || ext == ".m4v"
			isEncrypted := strings.HasSuffix(e.Name(), ".xyris")
			if isVideo || isEncrypted {
				return true
			}
		}
	}
	return false
}

func (a *App) onFileSelectedFromList(index int) {
	if index < 0 {
		return
	}
	
	// Get the item at the index
	mainText, secondaryText := a.fileList.GetItemText(index)
	
	// Check for parent directory
	if secondaryText == ".." || strings.Contains(mainText, "..") {
		a.currentPath = filepath.Dir(a.currentPath)
		a.loadDirectory(a.currentPath)
		return
	}
	
	// Extract the path from secondary text
	// The secondary text should contain the full path
	path := secondaryText
	if path == "" {
		// Try to match by main text
		for p, entry := range a.files {
			if entry == nil {
				continue
			}
			icon := "📁 "
			if !entry.IsDir {
				if entry.IsVideo {
					icon = "🎬 "
				} else if entry.IsEncrypted {
					icon = "🔒 "
				}
			}
			expectedName := icon + filepath.Base(entry.OriginalPath)
			if strings.Contains(mainText, expectedName) || strings.Contains(mainText, filepath.Base(entry.OriginalPath)) {
				path = p
				break
			}
		}
	}
	
	entry := a.files[path]
	if entry == nil {
		return
	}
	
	if entry.IsDir {
		a.currentPath = entry.OriginalPath
		a.loadDirectory(a.currentPath)
	} else if entry.IsVideo || entry.IsEncrypted {
		a.openWithMpv(entry.OriginalPath)
	}
}

func (a *App) openWithMpv(path string) {
	entry := a.files[path]
	if entry == nil {
		return
	}

	// If not encrypted, play directly
	if !entry.IsEncrypted {
		go a.playFile(path, "")
		return
	}

	// Get original filename from map
	dir := filepath.Dir(path)
	mapPath := filepath.Join(dir, ".xyris_map")
	renameMap := make(map[string]string)
	if data, err := os.ReadFile(mapPath); err == nil {
		json.Unmarshal(data, &renameMap)
	}
	filename := filepath.Base(path)
	originalName := renameMap[filename]
	if originalName == "" {
		originalName = filename
	}
	
	tempFile := filepath.Join("/tmp", "xyris_"+originalName)
	
	// Show loading modal
	a.showDecryptingModal(originalName, func() {
		session := a.sessionMgr.GetSession()
		if session == nil {
			a.app.QueueUpdateDraw(func() {
				a.hideModal()
				a.showError("Session not available")
			})
			return
		}
		
		err := session.DecryptFile(path, tempFile, func(current, total uint64, p string) {
			// Update progress in modal
			a.app.QueueUpdateDraw(func() {
				a.updateDecryptProgress(current, total)
			})
		})
		
		if err != nil {
			a.app.QueueUpdateDraw(func() {
				a.hideModal()
				a.showError("Decrypt failed: " + err.Error())
			})
			return
		}
		
		// Decryption done, play with mpv
		a.app.QueueUpdateDraw(func() {
			a.hideModal()
			go a.playFile(tempFile, tempFile)
		})
	})
}

func (a *App) showDecryptingModal(filename string, decryptFunc func()) {
	modal := tview.NewModal().
		SetText(fmt.Sprintf("🔓 Decrypting: %s\n\n[cyan]████████████████████[white] 0%%", filename)).
		AddButtons([]string{}).
		SetBackgroundColor(tcell.ColorDefault)
	
	modal.SetBorder(true).
		SetTitle(" 🔓 Decrypting ").
		SetTitleAlign(tview.AlignCenter)
	
	a.pages.AddPage("decrypting", modal, true, true)
	
	// Start decryption in background
	go decryptFunc()
}

func (a *App) updateDecryptProgress(current, total uint64) {
	percent := 0
	if total > 0 {
		percent = int(float64(current) / float64(total) * 100)
	}
	
	bar := strings.Repeat("█", percent/5) + strings.Repeat("░", 20-percent/5)
	
	if modal, ok := a.pages.GetPage("decrypting").(*tview.Modal); ok {
		modal.SetText(fmt.Sprintf("🔓 Decrypting...\n\n[cyan]%s[white] %d%%", bar, percent))
	}
}

func (a *App) hideModal() {
	a.pages.RemovePage("decrypting")
}

func (a *App) playFile(playPath, tempFile string) {
	cmd := exec.Command("mpv", playPath)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if err != nil {
		a.app.QueueUpdateDraw(func() {
			a.showError("mpv error: " + err.Error())
		})
	}
	// Clean up temp file
	if tempFile != "" {
		os.Remove(tempFile)
	}
}

func (a *App) encryptSelected() {
	index := a.fileList.GetCurrentItem()
	if index < 0 {
		return
	}
	
	mainText, secondaryText := a.fileList.GetItemText(index)
	
	// Check for parent directory
	if secondaryText == ".." || strings.Contains(mainText, "..") {
		return
	}
	
	// Find the path from secondary text
	path := secondaryText
	if path == "" {
		// Try to match by main text
		var targetPath string
		for p, entry := range a.files {
			if entry == nil {
				continue
			}
			icon := "📁 "
			if !entry.IsDir {
				if entry.IsVideo {
					icon = "🎬 "
				} else if entry.IsEncrypted {
					icon = "🔒 "
				}
			}
			expectedName := icon + filepath.Base(entry.OriginalPath)
			if strings.Contains(mainText, expectedName) || strings.Contains(mainText, filepath.Base(entry.OriginalPath)) {
				targetPath = p
				break
			}
		}
		path = targetPath
	}
	
	if path == "" {
		return
	}
	
	entry, ok := a.files[path]
	if !ok || entry.IsDir || entry.IsEncrypted {
		return
	}
	
	// Encrypt: rename to hash, delete original
	hashName := hashPath(entry.OriginalPath) + ".xyris"
	dst := filepath.Join(filepath.Dir(entry.OriginalPath), hashName)

	err := a.sessionMgr.GetSession().EncryptFile(entry.OriginalPath, dst, func(current, total uint64, path string) {})
	if err != nil {
		a.showError(err.Error())
		return
	}

	// Delete original
	os.Remove(entry.OriginalPath)

	// Update entry
	entry.OriginalPath = entry.OriginalPath
	entry.EncryptedPath = dst
	entry.IsEncrypted = true

	a.refreshBrowser()
}

func (a *App) decryptSelected() {
	index := a.fileList.GetCurrentItem()
	if index < 0 {
		return
	}
	
	mainText, secondaryText := a.fileList.GetItemText(index)
	
	// Check for parent directory
	if secondaryText == ".." || strings.Contains(mainText, "..") {
		return
	}
	
	path := secondaryText
	if path == "" {
		return
	}
	
	entry := a.files[path]
	if entry == nil || !entry.IsEncrypted {
		return
	}

	// Decrypt: restore original name, delete encrypted
	dst := entry.OriginalPath

	err := a.sessionMgr.GetSession().DecryptFile(path, dst, func(current, total uint64, path string) {})
	if err != nil {
		a.showError(err.Error())
		return
	}

	// Delete encrypted
	os.Remove(path)

	// Update entry
	entry.IsEncrypted = false
	entry.EncryptedPath = ""

	a.refreshBrowser()
}

func (a *App) refreshBrowser() {
	a.loadDirectory(a.currentPath)
}

func hashPath(path string) string {
	hash := sha256.Sum256([]byte(path))
	return hex.EncodeToString(hash[:])[:16] + ".xyris"
}

func (a *App) Run() error {
	a.app.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		switch event.Key() {
		case tcell.KeyRune:
			switch event.Rune() {
			case 'q', 'Q':
				a.app.Stop()
				return nil
			case 'l', 'L':
				a.sessionMgr.Lock()
				a.pages.SwitchToPage("login")
				return nil
			case 'e', 'E':
				a.encryptSelected()
				return nil
			case 'd', 'D':
				a.decryptSelected()
				return nil
			case 'o', 'O':
				index := a.fileList.GetCurrentItem()
				if index >= 0 {
					a.onFileSelectedFromList(index)
				}
				return nil
			case 'r', 'R':
				a.refreshBrowser()
				return nil
			}
		}
		return event
	})
	return a.app.SetRoot(a.pages, true).EnableMouse(true).Run()
}