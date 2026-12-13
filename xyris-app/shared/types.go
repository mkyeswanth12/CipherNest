package shared

import (
	"xyris-app/core"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/lipgloss"
)

// Screen type
type Screen int

const (
	ScreenLogin Screen = iota
	ScreenBrowser
	ScreenEncrypt
	ScreenDecrypt
	ScreenKeyManager
	ScreenSettings
	ScreenStatus
)

// AppInterface defines the interface that screens use to interact with the app
type AppInterface interface {
	SwitchScreen(screen Screen) tea.Cmd
	SessionMgr() *core.SessionManager
	Styles() *Styles
	KeyMap() *KeyMap
}

// ScreenSwitchMsg
type ScreenSwitchMsg struct {
	Screen Screen
}

func SwitchScreen(screen Screen) tea.Cmd {
	return func() tea.Msg {
		return ScreenSwitchMsg{Screen: screen}
	}
}

// KeyMap defines all keybindings
type KeyMap struct {
	Up        key.Binding
	Down      key.Binding
	Left      key.Binding
	Right     key.Binding
	PageUp    key.Binding
	PageDown  key.Binding
	Home      key.Binding
	End       key.Binding

	Select      key.Binding
	SelectAll   key.Binding
	DeselectAll key.Binding
	Enter       key.Binding
	Back        key.Binding
	Refresh     key.Binding

	Encrypt      key.Binding
	Decrypt      key.Binding
	NewKey       key.Binding
	ImportKey    key.Binding
	ExportKey    key.Binding
	RotateKey    key.Binding
	DeleteKey    key.Binding
	ChangePass   key.Binding

	Lock     key.Binding
	Unlock   key.Binding
	Logout   key.Binding

	Help       key.Binding
	Settings   key.Binding
	Quit       key.Binding
	Search     key.Binding
	Command    key.Binding

	UpVim    key.Binding
	DownVim  key.Binding
	LeftVim  key.Binding
	RightVim key.Binding
}

func DefaultKeyMap() *KeyMap {
	return &KeyMap{
		Up: key.NewBinding(key.WithKeys("up"), key.WithHelp("↑", "up")),
		Down: key.NewBinding(key.WithKeys("down"), key.WithHelp("↓", "down")),
		Left: key.NewBinding(key.WithKeys("left"), key.WithHelp("←", "parent dir")),
		Right: key.NewBinding(key.WithKeys("right"), key.WithHelp("→", "enter dir")),
		PageUp: key.NewBinding(key.WithKeys("pgup"), key.WithHelp("pgup", "page up")),
		PageDown: key.NewBinding(key.WithKeys("pgdown"), key.WithHelp("pgdn", "page down")),
		Home: key.NewBinding(key.WithKeys("home"), key.WithHelp("home", "first item")),
		End: key.NewBinding(key.WithKeys("end"), key.WithHelp("end", "last item")),

		Select: key.NewBinding(key.WithKeys(" "), key.WithHelp("space", "toggle select")),
		SelectAll: key.NewBinding(key.WithKeys("a"), key.WithHelp("a", "select all")),
		DeselectAll: key.NewBinding(key.WithKeys("A"), key.WithHelp("A", "deselect all")),
		Enter: key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "open/confirm")),
		Back: key.NewBinding(key.WithKeys("backspace", "esc"), key.WithHelp("esc/backspace", "back/cancel")),
		Refresh: key.NewBinding(key.WithKeys("r", "f5"), key.WithHelp("r", "refresh")),

		Encrypt: key.NewBinding(key.WithKeys("e"), key.WithHelp("e", "encrypt")),
		Decrypt: key.NewBinding(key.WithKeys("d"), key.WithHelp("d", "decrypt")),
		NewKey: key.NewBinding(key.WithKeys("n"), key.WithHelp("n", "new key")),
		ImportKey: key.NewBinding(key.WithKeys("i"), key.WithHelp("i", "import key")),
		ExportKey: key.NewBinding(key.WithKeys("x"), key.WithHelp("x", "export key")),
		RotateKey: key.NewBinding(key.WithKeys("R"), key.WithHelp("R", "rotate key")),
		DeleteKey: key.NewBinding(key.WithKeys("x", "delete"), key.WithHelp("x", "delete key")),
		ChangePass: key.NewBinding(key.WithKeys("p"), key.WithHelp("p", "change passphrase")),

		Lock: key.NewBinding(key.WithKeys("l"), key.WithHelp("l", "lock session")),
		Unlock: key.NewBinding(key.WithKeys("u"), key.WithHelp("u", "unlock session")),
		Logout: key.NewBinding(key.WithKeys("L"), key.WithHelp("L", "logout")),

		Help: key.NewBinding(key.WithKeys("?", "h", "f1"), key.WithHelp("?", "help")),
		Settings: key.NewBinding(key.WithKeys("s"), key.WithHelp("s", "settings")),
		Quit: key.NewBinding(key.WithKeys("q", "ctrl+c"), key.WithHelp("q", "quit")),
		Search: key.NewBinding(key.WithKeys("/"), key.WithHelp("/", "search")),
		Command: key.NewBinding(key.WithKeys(":"), key.WithHelp(":", "command")),

		UpVim: key.NewBinding(key.WithKeys("k"), key.WithHelp("k", "up")),
		DownVim: key.NewBinding(key.WithKeys("j"), key.WithHelp("j", "down")),
		LeftVim: key.NewBinding(key.WithKeys("h"), key.WithHelp("h", "parent dir")),
		RightVim: key.NewBinding(key.WithKeys("l"), key.WithHelp("l", "enter dir")),
	}
}

func (k *KeyMap) ShortHelp() []key.Binding {
	return []key.Binding{
		k.Up, k.Down, k.Left, k.Right,
		k.Enter, k.Back, k.Select,
		k.Encrypt, k.Decrypt,
		k.Help, k.Quit,
	}
}

func (k *KeyMap) FullHelp() [][]key.Binding {
	return [][]key.Binding{
		{k.Up, k.Down, k.Left, k.Right, k.PageUp, k.PageDown, k.Home, k.End},
		{k.UpVim, k.DownVim, k.LeftVim, k.RightVim},
		{k.Enter, k.Back, k.Select, k.SelectAll, k.DeselectAll, k.Refresh},
		{k.Encrypt, k.Decrypt, k.NewKey, k.ImportKey, k.ExportKey, k.RotateKey, k.DeleteKey, k.ChangePass},
		{k.Lock, k.Unlock, k.Logout},
		{k.Help, k.Settings, k.Search, k.Command, k.Quit},
	}
}

// Styles
type Styles struct {
	Base        lipgloss.Style
	Title       lipgloss.Style
	Subtitle    lipgloss.Style
	Success     lipgloss.Style
	Error       lipgloss.Style
	Warning     lipgloss.Style
	Muted       lipgloss.Style
	Box         lipgloss.Style
	FocusedBox  lipgloss.Style
	Input       lipgloss.Style
	FocusedInput lipgloss.Style
	Button      lipgloss.Style
	SecondaryButton lipgloss.Style
	ProgressBar lipgloss.Style
	StatusBar   lipgloss.Style
	Help        lipgloss.Style
	KeyHint     lipgloss.Style
	KeyDesc     lipgloss.Style
	Dir         lipgloss.Style
	File        lipgloss.Style
	EncryptedFile lipgloss.Style
	SelectedFile lipgloss.Style
	SelectedEncryptedFile lipgloss.Style
	Cursor      lipgloss.Style
	Modal       lipgloss.Style
	ProgressFull string
	ProgressEmpty string

	IconDir         string
	IconDirOpen     string
	IconFile        string
	IconEncrypted   string
	IconSelected    string
	IconLock        string
	IconUnlock      string
	IconEncrypt     string
	IconDecrypt     string
	IconKey         string
	IconSettings    string
	IconHelp        string
	IconLockIcon    string
	IconUnlockIcon  string
	IconFolder      string
	IconFileIcon    string
	IconEncryptedFile string
	IconCheck       string
	IconCross       string
	IconArrowRight  string
	IconArrowDown   string
	IconVideo       string
	IconAudio       string
	IconImage       string
	IconPDF         string
	IconArchive     string
	IconCode        string
	IconText        string
	IconMarkdown    string
	IconConfig      string
	IconDatabase    string
	IconFont        string
	IconExecutable  string
	IconSymlink     string
	IconHidden      string
	IconUnknown     string
	IconSymlinkDir  string
}

func DefaultStyles() *Styles {
	s := &Styles{}
	s.Base = lipgloss.NewStyle().
		Background(lipgloss.Color("#111827")).
		Foreground(lipgloss.Color("#F9FAFB"))

	s.Title = lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("#7C3AED")).
		MarginBottom(1)

	s.Subtitle = lipgloss.NewStyle().
		Foreground(lipgloss.Color("#06B6D4")).
		MarginBottom(1)

	s.Success = lipgloss.NewStyle().Foreground(lipgloss.Color("#10B981"))
	s.Error = lipgloss.NewStyle().Foreground(lipgloss.Color("#EF4444")).Bold(true)
	s.Warning = lipgloss.NewStyle().Foreground(lipgloss.Color("#F59E0B"))
	s.Muted = lipgloss.NewStyle().Foreground(lipgloss.Color("#6B7280"))

	s.Box = lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("#374151")).
		Padding(1, 2).
		Background(lipgloss.Color("#111827"))

	s.FocusedBox = s.Box.BorderForeground(lipgloss.Color("#7C3AED"))

	s.Input = lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("#374151")).
		Padding(0, 1).
		Width(50)

	s.FocusedInput = s.Input.BorderForeground(lipgloss.Color("#7C3AED"))

	s.Button = lipgloss.NewStyle().
		Padding(0, 2).
		Foreground(lipgloss.Color("#111827")).
		Background(lipgloss.Color("#7C3AED")).
		Bold(true)

	s.SecondaryButton = lipgloss.NewStyle().
		Padding(0, 2).
		Foreground(lipgloss.Color("#7C3AED")).
		Background(lipgloss.Color("#111827")).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("#7C3AED"))

	s.ProgressBar = lipgloss.NewStyle().
		Foreground(lipgloss.Color("#7C3AED")).
		Background(lipgloss.Color("#6B7280"))

	s.StatusBar = lipgloss.NewStyle().
		Background(lipgloss.Color("#374151")).
		Foreground(lipgloss.Color("#F9FAFB")).
		Padding(0, 1)

	s.Help = lipgloss.NewStyle().
		Foreground(lipgloss.Color("#6B7280")).
		Italic(true)

	s.KeyHint = lipgloss.NewStyle().Foreground(lipgloss.Color("#06B6D4")).Bold(true)
	s.KeyDesc = lipgloss.NewStyle().Foreground(lipgloss.Color("#6B7280"))

	s.Dir = lipgloss.NewStyle().Foreground(lipgloss.Color("#06B6D4")).Bold(true)
	s.File = lipgloss.NewStyle().Foreground(lipgloss.Color("#F9FAFB"))
	s.EncryptedFile = lipgloss.NewStyle().Foreground(lipgloss.Color("#F59E0B")).Italic(true)
	s.SelectedFile = lipgloss.NewStyle().
		Foreground(lipgloss.Color("#111827")).
		Background(lipgloss.Color("#7C3AED")).
		Bold(true)
	s.SelectedEncryptedFile = lipgloss.NewStyle().
		Foreground(lipgloss.Color("#111827")).
		Background(lipgloss.Color("#F59E0B")).
		Bold(true)

	s.Cursor = lipgloss.NewStyle().
		Foreground(lipgloss.Color("#7C3AED")).
		Bold(true)

	s.Modal = lipgloss.NewStyle().
		Border(lipgloss.DoubleBorder()).
		BorderForeground(lipgloss.Color("#7C3AED")).
		Background(lipgloss.Color("#111827")).
		Padding(1, 3)

	s.ProgressFull = "█"
	s.ProgressEmpty = "░"

	s.IconDir = "📁 "
	s.IconDirOpen = "📂 "
	s.IconFile = "📄 "
	s.IconEncrypted = "🔒 "
	s.IconSelected = "▸ "
	s.IconLock = "🔒 "
	s.IconUnlock = "🔓 "
	s.IconEncrypt = "🔐 "
	s.IconDecrypt = "🔓 "
	s.IconKey = "🔑 "
	s.IconSettings = "⚙️ "
	s.IconHelp = "❓ "
	s.IconLockIcon = "🔒 "
	s.IconUnlockIcon = "🔓 "
	s.IconFolder = "📂 "
	s.IconFileIcon = "📄 "
	s.IconEncryptedFile = "🔒 "
	s.IconCheck = "✓ "
	s.IconCross = "✗ "
	s.IconArrowRight = "▸ "
	s.IconArrowDown = "▾ "
	s.IconVideo = "🎬 "
	s.IconAudio = "🎵 "
	s.IconImage = "🖼️ "
	s.IconPDF = "📕 "
	s.IconArchive = "📦 "
	s.IconCode = "💻 "
	s.IconText = "📝 "
	s.IconMarkdown = "📝 "
	s.IconConfig = "⚙️ "
	s.IconDatabase = "🗄️ "
	s.IconFont = "🔤 "
	s.IconExecutable = "⚡ "
	s.IconSymlink = "🔗 "
	s.IconHidden = "👻 "
	s.IconUnknown = "❓ "
	s.IconSymlinkDir = "🔗 "

	return s
}

func (s *Styles) GetFileIcon(name string, isDir bool, isEncrypted bool, isSymlink bool) string {
	if isSymlink {
		return s.IconSymlink
	}
	if isDir {
		return s.IconDir
	}
	if isEncrypted {
		return s.IconEncryptedFile
	}
	return s.IconFile
}

func (s *Styles) GetFileIconStyle(name string, isDir bool, isEncrypted bool, isSymlink bool, selected bool) lipgloss.Style {
	if selected {
		if isEncrypted {
			return s.SelectedEncryptedFile
		}
		return s.SelectedFile
	}
	if isEncrypted {
		return s.EncryptedFile
	}
	if isDir {
		return s.Dir
	}
	return s.File
}

func (s *Styles) RenderBox(content string) string {
	return s.Box.Render(content)
}