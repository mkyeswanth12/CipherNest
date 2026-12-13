package screens

import (
	"xyris-app/shared"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type SettingsScreen struct {
	app    shared.AppInterface
	styles *shared.Styles
}

func NewSettingsScreen(app shared.AppInterface) *SettingsScreen {
	return &SettingsScreen{
		app:    app,
		styles: shared.DefaultStyles(),
	}
}

func (s *SettingsScreen) SetApp(app shared.AppInterface) {
	s.app = app
	s.styles = app.Styles()
}

func (s *SettingsScreen) Init() tea.Cmd {
	return nil
}

func (s *SettingsScreen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "esc", "ctrl+c":
			return s, s.app.SwitchScreen(shared.ScreenBrowser)
		}
	}
	return s, nil
}

func (s *SettingsScreen) View() string {
	content := lipgloss.JoinVertical(lipgloss.Left,
		lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#7C3AED")).Render("⚙️ Settings"),
		"",
		"Default key path: ~/.xyris/keys/xyris_rsa_key",
		"Idle timeout: 15 minutes",
		"Absolute timeout: 8 hours",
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