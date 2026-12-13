package screens

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"xyris-app/core"
	"xyris-app/shared"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/lipgloss"
)

type FileItem struct {
	name        string
	path        string
	relPath     string
	size        int64
	isDir       bool
	isEncrypted bool
	selected    bool
	depth       int
}

func (f FileItem) FilterValue() string { return f.name }

type FileDelegate struct {
	styles *shared.Styles
}

func NewFileDelegate(styles *shared.Styles) *FileDelegate {
	return &FileDelegate{styles: styles}
}

func (d *FileDelegate) Height() int                             { return 1 }
func (d *FileDelegate) Spacing() int                            { return 0 }
func (d *FileDelegate) Update(msg tea.Msg, m *list.Model) tea.Cmd { return nil }

func (d *FileDelegate) Render(w io.Writer, m list.Model, index int, item list.Item) {
	f := item.(FileItem)
	
	icon := d.styles.GetFileIcon(f.name, f.isDir, f.isEncrypted, false)
	style := d.styles.GetFileIconStyle(f.name, f.isDir, false, false, f.selected)
	
	selectMark := "  "
	if f.selected {
		selectMark = d.styles.IconCheck + " "
	}
	
	name := f.name
	if len(name) > 40 {
		name = name[:37] + "..."
	}
	
	sizeStr := ""
	if !f.isDir {
		sizeStr = formatSize(f.size)
	}
	
	line := fmt.Sprintf("%s%s%s %s%s %s",
		strings.Repeat("  ", f.depth),
		d.styles.IconSelected,
		selectMark,
		icon,
		style.Render(name),
		lipgloss.NewStyle().Foreground(lipgloss.Color("#6B7280")).Render(" "+sizeStr),
	)
	
	fmt.Fprint(w, line)
}

type BrowserScreen struct {
	app        shared.AppInterface
	sessionMgr *core.SessionManager
	list       list.Model
	cwd        string
	keyMap     *shared.KeyMap
	styles     *shared.Styles
}

func NewBrowserScreen(app shared.AppInterface) *BrowserScreen {
	cwd, _ := os.Getwd()
	items := loadDirectory(cwd)
	
	delegate := NewFileDelegate(shared.DefaultStyles())
	l := list.New(items, delegate, 80, 24)
	l.Title = "📁 Xyris Browser - " + cwd
	l.SetShowStatusBar(true)
	l.SetFilteringEnabled(false)
	l.SetShowHelp(false)
	l.Styles.Title = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#7C3AED"))
	l.Styles.PaginationStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#6B7280"))
	l.Styles.HelpStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#6B7280"))
	
	return &BrowserScreen{
		app:        app,
		sessionMgr: app.SessionMgr(),
		list:       l,
		cwd:        cwd,
		keyMap:     shared.DefaultKeyMap(),
		styles:     shared.DefaultStyles(),
	}
}

func loadDirectory(path string) []list.Item {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil
	}
	
	var items []list.Item
	for _, e := range entries {
		info, _ := e.Info()
		isEnc := false
		if !e.IsDir() {
			isEnc = strings.HasSuffix(e.Name(), ".xyris")
		}
		items = append(items, FileItem{
			name:        e.Name(),
			path:        filepath.Join(path, e.Name()),
			relPath:     e.Name(),
			size:        info.Size(),
			isDir:       e.IsDir(),
			isEncrypted: isEnc,
			selected:    false,
			depth:       0,
		})
	}
	return items
}

func (b *BrowserScreen) SetApp(app shared.AppInterface) {
	b.app = app
	b.sessionMgr = app.SessionMgr()
	b.keyMap = app.KeyMap()
	b.styles = app.Styles()
}

func (b *BrowserScreen) Init() tea.Cmd {
	return nil
}

func (b *BrowserScreen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd
	
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch {
		case key.Matches(msg, b.keyMap.Quit):
			return b, tea.Quit
		case key.Matches(msg, b.keyMap.Lock):
			b.sessionMgr.Lock()
			return b, SwitchScreen(shared.ScreenLogin)
		case key.Matches(msg, b.keyMap.Up), key.Matches(msg, b.keyMap.UpVim):
			b.list.CursorUp()
		case key.Matches(msg, b.keyMap.Down), key.Matches(msg, b.keyMap.DownVim):
			b.list.CursorDown()
		case key.Matches(msg, b.keyMap.Enter), key.Matches(msg, b.keyMap.RightVim):
			return b, b.handleEnter()
		case key.Matches(msg, b.keyMap.Back), key.Matches(msg, b.keyMap.LeftVim):
			return b, b.handleBack()
		case key.Matches(msg, b.keyMap.Select):
			return b, b.toggleSelect()
		case key.Matches(msg, b.keyMap.Encrypt):
			return b, b.handleEncrypt()
		case key.Matches(msg, b.keyMap.Decrypt):
			return b, b.handleDecrypt()
		case key.Matches(msg, b.keyMap.Help):
			return b, SwitchScreen(shared.ScreenStatus)
		case key.Matches(msg, b.keyMap.Settings):
			return b, SwitchScreen(shared.ScreenSettings)
		case key.Matches(msg, b.keyMap.NewKey):
			return b, SwitchScreen(shared.ScreenKeyManager)
		}
	}
	
	var cmd tea.Cmd
	b.list, cmd = b.list.Update(msg)
	cmds = append(cmds, cmd)
	
	return b, tea.Batch(cmds...)
}

func (b *BrowserScreen) handleEnter() tea.Cmd {
	item := b.list.SelectedItem()
	if item == nil {
		return nil
	}
	f := item.(FileItem)
	if f.isDir {
		b.cwd = f.path
		b.list.SetItems(loadDirectory(b.cwd))
		b.list.ResetSelected()
		b.list.Title = "📁 Xyris Browser - " + b.cwd
	}
	return nil
}

func (b *BrowserScreen) handleBack() tea.Cmd {
	parent := filepath.Dir(b.cwd)
	if parent != b.cwd {
		b.cwd = parent
		b.list.SetItems(loadDirectory(b.cwd))
		b.list.ResetSelected()
		b.list.Title = "📁 Xyris Browser - " + b.cwd
	}
	return nil
}

func (b *BrowserScreen) toggleSelect() tea.Cmd {
	item := b.list.SelectedItem()
	if item == nil {
		return nil
	}
	f := item.(FileItem)
	f.selected = !f.selected
	items := b.list.Items()
	for i, it := range items {
		if it.(FileItem).path == f.path {
			items[i] = f
			break
		}
	}
	b.list.SetItems(items)
	return nil
}

func (b *BrowserScreen) getSelectedItems() []list.Item {
	var selected []list.Item
	for _, item := range b.list.Items() {
		f := item.(FileItem)
		if f.selected {
			selected = append(selected, item)
		}
	}
	return selected
}

func (b *BrowserScreen) handleEncrypt() tea.Cmd {
	items := b.getSelectedItems()
	if len(items) == 0 {
		if sel := b.list.SelectedItem(); sel != nil {
			items = []list.Item{sel}
		}
	}
	if len(items) == 0 {
		return nil
	}
	
	var paths []string
	for _, item := range items {
		f := item.(FileItem)
		if !f.isEncrypted && !f.isDir {
			paths = append(paths, f.path)
		}
	}
	
	if len(paths) == 0 {
		return nil
	}
	
	return func() tea.Msg {
		return OperationStartMsg{Paths: paths, Encrypt: true}
	}
}

func (b *BrowserScreen) handleDecrypt() tea.Cmd {
	items := b.getSelectedItems()
	if len(items) == 0 {
		if sel := b.list.SelectedItem(); sel != nil {
			items = []list.Item{sel}
		}
	}
	if len(items) == 0 {
		return nil
	}
	
	var paths []string
	for _, item := range items {
		f := item.(FileItem)
		if f.isEncrypted {
			paths = append(paths, f.path)
		}
	}
	
	if len(paths) == 0 {
		return nil
	}
	
	return func() tea.Msg {
		return OperationStartMsg{Paths: paths, Encrypt: false}
	}
}

type OperationStartMsg struct {
	Paths   []string
	Encrypt bool
}

func (b *BrowserScreen) View() string {
	return b.list.View()
}

func formatSize(size int64) string {
	const unit = 1024
	if size < unit {
		return fmt.Sprintf("%d B", size)
	}
	div, exp := int64(unit), 0
	for n := size / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(size)/float64(div), "KMGTPE"[exp])
}