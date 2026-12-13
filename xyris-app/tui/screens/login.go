package screens

import (
	"fmt"
	"os"
	"xyris-app/core"
	"xyris-app/shared"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/lipgloss"
)

type LoginScreen struct {
	app        shared.AppInterface
	sessionMgr *core.SessionManager
	keyInput   textinput.Model
	passInput  textinput.Model
	focused    int // 0 = key, 1 = passphrase
	errMsg     string
}

func NewLoginScreen(app shared.AppInterface) *LoginScreen {
	keyInput := textinput.New()
	keyInput.Placeholder = "Path to private key (e.g. ~/.xyris/keys/xyris_rsa_key)"
	keyInput.Focus()
	keyInput.CharLimit = 256
	keyInput.Width = 60

	passInput := textinput.New()
	passInput.Placeholder = "Master passphrase (empty for none)"
	passInput.EchoMode = textinput.EchoPassword
	passInput.EchoCharacter = '•'
	passInput.CharLimit = 128
	passInput.Width = 60

	return &LoginScreen{
		app:        app,
		sessionMgr: app.SessionMgr(),
		keyInput:   keyInput,
		passInput:  passInput,
		focused:    0,
	}
}

func (s *LoginScreen) SetApp(app shared.AppInterface) {
	s.app = app
	s.sessionMgr = app.SessionMgr()
}

func (s *LoginScreen) Init() tea.Cmd {
	return textinput.Blink
}

func (s *LoginScreen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.KeyMsg:
		keyStr := msg.String()
		isEnter := msg.Type == tea.KeyEnter || keyStr == "enter" || keyStr == "\n" || keyStr == "\r" || keyStr == "return"

		// DEBUG: Log all keys
		fmt.Fprintf(os.Stderr, "KEY: Type=%v String=%q focused=%d isEnter=%v\n", msg.Type, keyStr, s.focused, isEnter)

		// Handle Enter FIRST - before any other processing
		if isEnter {
			fmt.Fprintf(os.Stderr, "ENTER HANDLED focused=%d\n", s.focused)
			if s.focused == 1 {
				return s, s.attemptLogin()
			}
			s.focused = 1
			s.updateFocus()
			return s, tea.Batch(cmds...)
		}

		switch {
		case msg.Type == tea.KeyTab || keyStr == "tab" || keyStr == "down":
			s.focused = (s.focused + 1) % 2
			s.updateFocus()
			return s, tea.Batch(cmds...)
		case msg.Type == tea.KeyShiftTab || keyStr == "shift+tab" || keyStr == "up":
			s.focused = (s.focused - 1 + 2) % 2
			s.updateFocus()
			return s, tea.Batch(cmds...)
		case msg.Type == tea.KeyEscape || keyStr == "esc" || keyStr == "ctrl+c":
			return s, tea.Quit
		}

	case LoginFailedMsg:
		s.errMsg = msg.Err.Error()
		return s, nil
	case shared.ScreenSwitchMsg:
		return s, s.app.SwitchScreen(msg.Screen)
	}

	var cmd tea.Cmd
	switch s.focused {
	case 0:
		s.keyInput, cmd = s.keyInput.Update(msg)
	case 1:
		s.passInput, cmd = s.passInput.Update(msg)
	}
	cmds = append(cmds, cmd)
	return s, tea.Batch(cmds...)
}

func (s *LoginScreen) updateFocus() {
	s.keyInput.Blur()
	s.passInput.Blur()
	if s.focused == 0 {
		s.keyInput.Focus()
	} else {
		s.passInput.Focus()
	}
}

func (s *LoginScreen) attemptLogin() tea.Cmd {
	keyPath := s.keyInput.Value()
	passphrase := s.passInput.Value()

	fmt.Fprintf(os.Stderr, "ATTEMPT LOGIN: keyPath=%q passphraseLen=%d\n", keyPath, len(passphrase))

	if keyPath == "" {
		s.errMsg = "Private key path is required"
		return nil
	}

	return func() tea.Msg {
		fmt.Fprintf(os.Stderr, "UNLOCK: calling sessionMgr.Unlock\n")
		err := s.sessionMgr.Unlock(keyPath, passphrase)
		fmt.Fprintf(os.Stderr, "UNLOCK: returned err=%v\n", err)
		if err != nil {
			return LoginFailedMsg{Err: err}
		}
		fmt.Fprintf(os.Stderr, "UNLOCK: success, returning ScreenSwitchMsg\n")
		return ScreenSwitchMsg{Screen: shared.ScreenBrowser}
	}
}

type LoginFailedMsg struct {
	Err error
}

func (s *LoginScreen) View() string {
	keyStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#6B7280"))
	if s.focused == 0 {
		keyStyle = keyStyle.Foreground(lipgloss.Color("#7C3AED"))
	}

	passStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#6B7280"))
	if s.focused == 1 {
		passStyle = passStyle.Foreground(lipgloss.Color("#7C3AED"))
	}

	content := lipgloss.JoinVertical(lipgloss.Left,
		lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#7C3AED")).Render("🔐 Xyris - Hybrid Encryption"),
		"",
		lipgloss.NewStyle().Foreground(lipgloss.Color("#7C3AED")).Render("Private Key Path:"),
		s.keyInput.View(),
		"",
		lipgloss.NewStyle().Foreground(lipgloss.Color("#6B7280")).Render("Master Passphrase:"),
		s.passInput.View(),
		"",
		lipgloss.NewStyle().Foreground(lipgloss.Color("#6B7280")).Render("Tab/↑↓: switch fields  •  Enter: unlock  •  Esc: quit"),
	)

	if s.errMsg != "" {
		content += "\n\n" + lipgloss.NewStyle().Foreground(lipgloss.Color("#EF4444")).Render("Error: "+s.errMsg)
	}

	style := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("#7C3AED")).
		Padding(1, 2).
		Margin(1, 2)

	return style.Render(content)
}