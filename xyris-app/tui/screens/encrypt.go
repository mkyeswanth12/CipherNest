package screens

import (
	"fmt"
	"strings"

	"xyris-app/shared"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type EncryptScreen struct {
	app       shared.AppInterface
	operation *OperationProgress
	styles    *shared.Styles
}

func NewEncryptScreen(app shared.AppInterface) *EncryptScreen {
	return &EncryptScreen{
		app:    app,
		styles: shared.DefaultStyles(),
	}
}

func (s *EncryptScreen) SetApp(app shared.AppInterface) {
	s.app = app
	s.styles = app.Styles()
}

func (s *EncryptScreen) Init() tea.Cmd {
	return nil
}

func (s *EncryptScreen) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case OperationStartMsg:
		s.operation = &OperationProgress{
			TotalFiles: len(msg.Paths),
			Encrypt:    msg.Encrypt,
		}
		return s, s.startOperation(msg.Paths, msg.Encrypt)
	case OperationProgressMsg:
		if s.operation != nil {
			s.operation.CurrentFile = msg.CurrentFile
			s.operation.Current = msg.Current
			s.operation.Total = msg.Total
			s.operation.FileIndex = msg.FileIndex
			s.operation.TotalFiles = msg.TotalFiles
		}
	case OperationCompleteMsg:
		s.operation = nil
		return s, s.app.SwitchScreen(shared.ScreenBrowser)
	case tea.KeyMsg:
		if msg.String() == "esc" || msg.String() == "ctrl+c" {
			return s, s.app.SwitchScreen(shared.ScreenBrowser)
		}
	}
	return s, nil
}

func (s *EncryptScreen) startOperation(paths []string, encrypt bool) tea.Cmd {
	return func() tea.Msg {
		// This would call the core encryption functions
		// For now, just simulate
		return OperationCompleteMsg{}
	}
}

func (s *EncryptScreen) View() string {
	if s.operation == nil {
		return s.styles.RenderBox("No operation in progress")
	}

	progress := float64(s.operation.Current) / float64(s.operation.Total)
	filled := int(progress * float64(50))
	bar := "[" + strings.Repeat("█", filled) + strings.Repeat("░", 50-filled) + "]"

	status := "Encrypting"
	if !s.operation.Encrypt {
		status = "Decrypting"
	}

	content := lipgloss.JoinVertical(lipgloss.Left,
		lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#7C3AED")).Render("🔐 "+status+" Files"),
		"",
		lipgloss.NewStyle().Foreground(lipgloss.Color("#6B7280")).Render(fmt.Sprintf("File %d/%d", s.operation.FileIndex+1, s.operation.TotalFiles)),
		s.styles.RenderBox("Current: "+s.operation.CurrentFile),
		"",
		bar+" "+fmt.Sprintf("%.1f%%", 100*float64(s.operation.Current)/float64(s.operation.Total)),
		"",
		"Esc: cancel",
	)

	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("#7C3AED")).
		Padding(1, 2).
		Margin(1, 2).
		Render(content)
}

type OperationProgress struct {
	CurrentFile string
	Current     int64
	Total       int64
	FileIndex   int
	TotalFiles  int
	Encrypt     bool
}

type OperationProgressMsg struct {
	CurrentFile string
	Current     int64
	Total       int64
	FileIndex   int
	TotalFiles  int
}

type OperationCompleteMsg struct{}