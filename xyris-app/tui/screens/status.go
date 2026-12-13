package screens

import (
	"time"

	"xyris-app/core"
	"xyris-app/shared"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type StatusScreen struct {
	app        shared.AppInterface
	sessionMgr *core.SessionManager
	styles     *shared.Styles
}

func NewStatusScreen(app shared.AppInterface) *StatusScreen {
	return &StatusScreen{
		app:        app,
		sessionMgr: app.SessionMgr(),
		styles:     shared.DefaultStyles(),
	}
}

func (s *StatusScreen) SetApp(app shared.AppInterface) {
	s.app = app
	s.sessionMgr = app.SessionMgr()
}

func (s *StatusScreen) Init() tea.Cmd {
	return tea.Tick(1000000000, func(t time.Time) tea.Msg {
		return TickMsg{}
	})
}

type TickMsg struct{}

func (s *StatusScreen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "esc", "ctrl+c":
			return s, s.app.SwitchScreen(shared.ScreenBrowser)
		}
	case TickMsg:
		return s, tea.Tick(1000000000, func(t time.Time) tea.Msg {
			return TickMsg{}
		})
	}
	return s, nil
}

func (s *StatusScreen) View() string {
	status := "LOCKED"
	statusColor := lipgloss.Color("#EF4444")
	if s.sessionMgr.IsUnlocked() {
		status = "UNLOCKED"
		statusColor = lipgloss.Color("#10B981")
	}
	
	idle := s.sessionMgr.RemainingIdleTime()
	abs := s.sessionMgr.RemainingAbsoluteTime()
	
	content := lipgloss.JoinVertical(lipgloss.Left,
		lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#7C3AED")).Render("📊 Session Status"),
		"",
		lipgloss.JoinHorizontal(lipgloss.Left,
			lipgloss.NewStyle().Bold(true).Render("Status: "),
			lipgloss.NewStyle().Foreground(statusColor).Bold(true).Render(status),
		),
		"",
		lipgloss.JoinHorizontal(lipgloss.Left,
			lipgloss.NewStyle().Bold(true).Render("Idle timeout: "),
			lipgloss.NewStyle().Foreground(lipgloss.Color("#6B7280")).Render(idle.Round(time.Second).String()),
		),
		lipgloss.JoinHorizontal(lipgloss.Left,
			lipgloss.NewStyle().Bold(true).Render("Absolute timeout: "),
			lipgloss.NewStyle().Foreground(lipgloss.Color("#6B7280")).Render(abs.Round(time.Second).String()),
		),
		"",
		lipgloss.NewStyle().Foreground(lipgloss.Color("#6B7280")).Render("l - Lock session  •  Esc - Back to browser"),
	)
	
	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("#7C3AED")).
		Padding(1, 2).
		Margin(1, 2).
		Render(content)
}