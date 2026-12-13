package components

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/list"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"xyris-app/tui/styles"
)

// FileItem represents a file or directory in the tree
type FileItem struct {
	Name        string
	Path        string
	RelativePath string
	Size        int64
	IsDir       bool
	IsEncrypted bool
	IsSymlink   bool
	Selected    bool
	Depth       int
}

// FilterValue implements list.Item
func (f FileItem) FilterValue() string {
	return f.Name
}

// FileTreeDelegate renders file items in the list
type FileTreeDelegate struct {
	keyMap *KeyMap
}

func NewFileTreeDelegate(keyMap *KeyMap) *FileTreeDelegate {
	return &FileTreeDelegate{
		keyMap: keyMap,
	}
}

func (d *FileTreeDelegate) Height() int                             { return 1 }
func (d *FileTreeDelegate) Spacing() int                            { return 0 }
func (d *FileTreeDelegate) Update(msg tea.Msg, m *list.Model) tea.Cmd { return nil }

func (d *FileTreeDelegate) Render(w io.Writer, m list.Model, index int, item list.Item) {
	f := item.(FileItem)
	
	// Get icon and style
	icon := styles.GetFileIcon(f.Name, f.IsDir, f.IsEncrypted, false)
	style := styles.GetFileIconStyle(f.Name, f.IsDir, false, false, f.Selected)
	
	// Indentation based on depth
	indent := strings.Repeat("  ", f.Depth)
	
	// Selection indicator
	selectMark := "  "
	if f.Selected {
		selectMark = styles.IconCheck + " "
	}
	
	// Build the line
	name := f.Name
	if len(name) > 50 {
		name = name[:47] + "..."
	}
	
	sizeStr := ""
	if !f.IsDir {
		sizeStr = formatSize(f.Size)
	}
	
	// Encrypted indicator
	encMark := ""
	if f.IsEncrypted {
		encMark = " " + styles.IconEncrypted
	}
	
	line := fmt.Sprintf("%s%s%s %s%s %s",
		indent,
		styles.IconSelected,
		selectMark,
		icon,
		style.Render(name+encMark),
		lipgloss.NewStyle().Foreground(lipgloss.Color("#6B7280")).Render(" "+sizeStr),
	)
	
	fmt.Fprint(w, line)
}

type FileTreeModel struct {
	list     list.Model
	keyMap   *KeyMap
	styles   *Styles
	rootPath string
	cwd      string
	files    []FileItem
	selected map[string]bool
	focused  bool
}

func NewFileTreeModel(keyMap *KeyMap, styles *Styles, rootPath string) *FileTreeModel {
	m := &FileTreeModel{
		keyMap:   keyMap,
		styles:   styles,
		rootPath: rootPath,
		cwd:      rootPath,
		selected: make(map[string]bool),
	}
	m.reload()
	return m
}

func (m *FileTreeModel) reload() {
	entries, err := m.scanDirectory(m.cwd)
	if err != nil {
		// Handle error
		return
	}
	
	items := make([]list.Item, len(entries))
	for i, e := range entries {
		items[i] = e
	}
	
	delegate := NewFileTreeDelegate(m.keyMap, nil)
	m.list = list.New(items, delegate, 80, 24)
	m.list.Title = "Files: " + m.cwd
	m.list.SetShowStatusBar(true)
	m.list.SetFilteringEnabled(false)
	m.list.KeyMap.CursorUp = key.NewBinding(key.WithKeys("up", "k"))
	m.list.KeyMap.CursorDown = key.NewBinding(key.WithKeys("down", "j"))
	m.list.KeyMap.CursorLeft = key.NewBinding(key.WithKeys("left", "h", "backspace"))
	m.list.KeyMap.CursorRight = key.NewBinding(key.WithKeys("right", "l", "enter"))
	m.list.KeyMap.Quit = key.NewBinding(key.WithKeys("q", "ctrl+c"))
}

func (m *FileTreeModel) scanDirectory(path string) ([]FileItem, error) {
	// Implementation would scan the directory and return FileItems
	// This is a placeholder - actual implementation would use filepath.Walk
	return []FileItem{}, nil
}

func (m *FileTreeModel) Init() tea.Cmd {
	return nil
}

func (m *FileTreeModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd
	
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch {
		case key.Matches(msg, m.keyMap.Quit):
			return m, tea.Quit
		case key.Matches(msg, m.keyMap.Up), key.Matches(msg, m.keyMap.UpVim):
			m.list.CursorUp()
		case key.Matches(msg, m.keyMap.Down), key.Matches(msg, m.keyMap.DownVim):
			m.list.CursorDown()
		case key.Matches(msg, m.keyMap.Enter), key.Matches(msg, m.keyMap.RightVim):
			m.handleEnter()
		case key.Matches(msg, m.keyMap.Back), key.Matches(msg, m.keyMap.LeftVim):
			m.handleBack()
		case key.Matches(msg, m.keyMap.Space):
			m.toggleSelect()
		case key.Matches(msg, m.keyMap.Encrypt):
			return m, m.encryptSelected()
		case key.Matches(msg, m.keyMap.Decrypt):
			return m, m.decryptSelected()
		}
	}
	
	var cmd tea.Cmd
	m.list, cmd = m.list.Update(msg)
	cmds = append(cmds, cmd)
	
	return m, tea.Batch(cmds...)
}

func (m *FileTreeModel) handleEnter() tea.Cmd {
	item := m.list.SelectedItem()
	if item == nil {
		return nil
	}
	f := item.(FileItem)
	if f.IsDir {
		m.cwd = f.Path
		m.reload()
	}
	return nil
}

func (m *FileTreeModel) handleBack() tea.Cmd {
	parent := filepath.Dir(m.cwd)
	if parent != m.cwd {
		m.cwd = parent
		m.reload()
	}
	return nil
}

func (m *FileTreeModel) toggleSelect() tea.Cmd {
	item := m.list.SelectedItem()
	if item == nil {
		return nil
	}
	f := item.(FileItem)
	f.Selected = !f.Selected
	items := m.list.Items()
	for i, it := range items {
		if it.(FileItem).Path == f.Path {
			items[i] = f
			break
		}
	}
	m.list.SetItems(items)
	return nil
}

func (m *FileTreeModel) encryptSelected() tea.Cmd {
	// Get selected items and encrypt
	return nil
}

func (m *FileTreeModel) decryptSelected() tea.Cmd {
	// Get selected items and decrypt
	return nil
}

func (m *FileTreeModel) View() string {
	return m.list.View()
}

// Helper function to format file sizes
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