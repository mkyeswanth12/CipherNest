package screens

import (
	"xyris-app/shared"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type DecryptScreen struct {
	app    shared.AppInterface
	styles *shared.Styles
}

func NewDecryptScreen(app shared.AppInterface) *DecryptScreen {
	return &DecryptScreen{
		app:    app,
		styles: shared.DefaultStyles(),
	}
}

func (s *DecryptScreen) SetApp(app shared.AppInterface) {
	s.app = app
	s.styles = app.Styles()
}

func (s *DecryptScreen) Init() tea.Cmd {
	return nil
}

func (s *DecryptScreen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if msg.String() == "esc" || msg.String() == "ctrl+c" {
			return s, s.app.SwitchScreen(shared.ScreenBrowser)
		}
	}
	return s, nil
}

func (s *DecryptScreen) View() string {
	content := lipgloss.JoinVertical(lipgloss.Left,
		lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#EF4444")).Render("🔓 Decrypting Files"),
		"",
		"Not yet implemented",
	)
	return s.styles.RenderBox(content)
}