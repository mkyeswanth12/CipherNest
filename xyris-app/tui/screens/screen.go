package screens

import (
	"xyris-app/shared"

	tea "github.com/charmbracelet/bubbletea"
)

type ScreenSwitchMsg struct {
	Screen shared.Screen
}

func SwitchScreen(screen shared.Screen) tea.Cmd {
	return func() tea.Msg {
		return ScreenSwitchMsg{Screen: screen}
	}
}

type Screen interface {
	tea.Model
	SetApp(shared.AppInterface)
}