package tui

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