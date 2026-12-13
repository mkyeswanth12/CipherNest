package screens

import (
	"xyris-app/shared"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type KeyManagerScreen struct {
	app    shared.AppInterface
	styles *shared.Styles
}

func NewKeyManagerScreen(app shared.AppInterface) *KeyManagerScreen {
	return &KeyManagerScreen{
		app:    app,
		styles: shared.DefaultStyles(),
	}
}

func (s *KeyManagerScreen) SetApp(app shared.AppInterface) {
	s.app = app
	s.styles = app.Styles()
}

func (s *KeyManagerScreen) Init() tea.Cmd {
	return nil
}

func (s *KeyManagerScreen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "esc", "ctrl+c":
			return s, s.app.SwitchScreen(shared.ScreenBrowser)
		case "n":
			// New key
		case "i":
			// Import key
		case "x":
			// Export key
		case "r":
			// Rotate key
		case "d":
			// Delete key
		case "p":
			// Change passphrase
		}
	}
	return s, nil
}

func (s *KeyManagerScreen) View() string {
	content := lipgloss.JoinVertical(lipgloss.Left,
		lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#7C3AED")).Render("🔑 Key Manager"),
		"",
		"n  - Generate new key pair",
		"i  - Import key",
		"x  - Export key",
		"r  - Rotate key",
		"d  - Delete key",
		"p  - Change passphrase",
		"",
		"Esc/Backspace - Back to browser",
	)
	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("#7C3AED")).
		Padding(1, 2).
		Margin(1, 2).
		Render(content)
}