package tui

import (
	"fmt"
	"os"

	"xyris-app/core"
	"xyris-app/shared"
	"xyris-app/tui/screens"

	tea "github.com/charmbracelet/bubbletea"
)

type Model struct {
	sessionMgr   *core.SessionManager
	currentScreen shared.Screen
	screens      map[shared.Screen]tea.Model
	width        int
	height       int
}

func NewModel(sessionMgr *core.SessionManager) *Model {
	m := &Model{
		sessionMgr:    sessionMgr,
		currentScreen: shared.ScreenLogin,
		screens:       make(map[shared.Screen]tea.Model),
	}
	m.initScreens()
	return m
}

func (m *Model) initScreens() {
	m.screens[shared.ScreenLogin] = screens.NewLoginScreen(m)
	m.screens[shared.ScreenBrowser] = screens.NewBrowserScreen(m)
	m.screens[shared.ScreenEncrypt] = screens.NewEncryptScreen(m)
	m.screens[shared.ScreenDecrypt] = screens.NewDecryptScreen(m)
	m.screens[shared.ScreenKeyManager] = screens.NewKeyManagerScreen(m)
	m.screens[shared.ScreenSettings] = screens.NewSettingsScreen(m)
	m.screens[shared.ScreenStatus] = screens.NewStatusScreen(m)
}

func (m *Model) SwitchScreen(screen shared.Screen) tea.Cmd {
	m.currentScreen = screen
	return m.screens[m.currentScreen].Init()
}

func (m *Model) SessionMgr() *core.SessionManager {
	return m.sessionMgr
}

func (m *Model) Styles() *shared.Styles {
	return shared.DefaultStyles()
}

func (m *Model) KeyMap() *shared.KeyMap {
	return shared.DefaultKeyMap()
}

func (m *Model) Init() tea.Cmd {
	return m.screens[m.currentScreen].Init()
}

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	fmt.Fprintf(os.Stderr, "APP UPDATE: msg=%T currentScreen=%v\n", msg, m.currentScreen)
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		var cmd tea.Cmd
		m.screens[m.currentScreen], cmd = m.screens[m.currentScreen].Update(msg)
		return m, cmd
	case tea.KeyMsg:
		// Global quit
		if msg.String() == "q" || msg.String() == "ctrl+c" {
			if m.sessionMgr != nil {
				m.sessionMgr.Lock()
			}
			return m, tea.Quit
		}
		// Global lock
		if msg.String() == "l" {
			if m.sessionMgr != nil {
				m.sessionMgr.Lock()
			}
			return m, m.SwitchScreen(shared.ScreenLogin)
		}
	case shared.ScreenSwitchMsg:
		// Handle screen switch from child screens
		fmt.Fprintf(os.Stderr, "APP: ScreenSwitchMsg to %v\n", msg.Screen)
		return m, m.SwitchScreen(msg.Screen)
	}

	var cmd tea.Cmd
	m.screens[m.currentScreen], cmd = m.screens[m.currentScreen].Update(msg)
	return m, cmd
}

func (m *Model) View() string {
	return m.screens[m.currentScreen].View()
}