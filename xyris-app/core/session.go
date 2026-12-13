package core

import (
	"sync"
	"time"
)

type SessionManager struct {
	mu           sync.RWMutex
	session      *Session
	idleTimeout  time.Duration
	absTimeout   time.Duration
	lastActivity time.Time
}

func NewSessionManager() *SessionManager {
	return &SessionManager{
		idleTimeout: 15 * time.Minute,
		absTimeout:  8 * time.Hour,
	}
}

func (sm *SessionManager) Unlock(privKeyPath, passphrase string) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if sm.session != nil {
		sm.session.Close()
	}

	s := NewSession()
	if err := s.Unlock(privKeyPath, passphrase); err != nil {
		return err
	}

	sm.session = s
	sm.lastActivity = time.Now()
	return nil
}

func (sm *SessionManager) Lock() {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if sm.session != nil {
		sm.session.Lock()
		sm.session.Close()
		sm.session = nil
	}
}

func (sm *SessionManager) IsUnlocked() bool {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	if sm.session == nil {
		return false
	}

	if !sm.session.IsUnlocked() {
		return false
	}

	now := time.Now()
	if now.Sub(sm.lastActivity) > sm.idleTimeout {
		return false
	}

	if now.Sub(sm.lastActivity) > sm.absTimeout {
		return false
	}

	return true
}

func (sm *SessionManager) GetSession() *Session {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.session
}

func (sm *SessionManager) UpdateActivity() {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.lastActivity = time.Now()
}

func (sm *SessionManager) SetIdleTimeout(d time.Duration) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.idleTimeout = d
}

func (sm *SessionManager) SetAbsoluteTimeout(d time.Duration) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.absTimeout = d
}

func (sm *SessionManager) RemainingIdleTime() time.Duration {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	if sm.session == nil {
		return 0
	}
	elapsed := time.Since(sm.lastActivity)
	if elapsed >= sm.idleTimeout {
		return 0
	}
	return sm.idleTimeout - elapsed
}

func (sm *SessionManager) RemainingAbsoluteTime() time.Duration {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	if sm.session == nil {
		return 0
	}
	elapsed := time.Since(sm.lastActivity)
	if elapsed >= sm.absTimeout {
		return 0
	}
	return sm.absTimeout - elapsed
}