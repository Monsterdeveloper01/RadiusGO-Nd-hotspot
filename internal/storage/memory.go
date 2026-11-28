package storage

import (
	"sync"
	"time"
)

type MemoryStore struct {
	mu       sync.RWMutex
	users    map[string]*User
	sessions map[string]*Session
}

func NewMemoryStore() *MemoryStore {
	store := &MemoryStore{
		users:    make(map[string]*User),
		sessions: make(map[string]*Session),
	}

	// Pre-seed some demo vouchers for immediate testing
	store.users["demo1"] = &User{
		Username:       "demo1",
		Password:       "demo1",
		RateLimit:      "5M/5M",
		SessionTimeout: 3600, // 1 hour
		IsActive:       true,
	}
	store.users["vip123"] = &User{
		Username:       "vip123",
		Password:       "vip123",
		RateLimit:      "20M/20M",
		SessionTimeout: 86400, // 24 hours
		IsActive:       true,
	}

	return store
}

func (m *MemoryStore) GetUser(username string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	user, exists := m.users[username]
	if !exists {
		return nil, ErrUserNotFound
	}
	return user, nil
}

func (m *MemoryStore) StartSession(s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	s.Status = "active"
	s.StartTime = time.Now()
	s.LastUpdate = time.Now()
	m.sessions[s.SessionID] = s
	return nil
}

func (m *MemoryStore) UpdateSession(s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	existing, exists := m.sessions[s.SessionID]
	if !exists {
		s.Status = "active"
		s.StartTime = time.Now()
		s.LastUpdate = time.Now()
		m.sessions[s.SessionID] = s
		return nil
	}

	existing.BytesIn = s.BytesIn
	existing.BytesOut = s.BytesOut
	existing.SessionTime = s.SessionTime
	existing.LastUpdate = time.Now()
	return nil
}

func (m *MemoryStore) StopSession(sessionID string, bytesIn, bytesOut uint64, sessionTime uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	session, exists := m.sessions[sessionID]
	if !exists {
		return ErrSessionNotFound
	}

	session.BytesIn = bytesIn
	session.BytesOut = bytesOut
	session.SessionTime = sessionTime
	session.StopTime = time.Now()
	session.Status = "stopped"
	return nil
}

func (m *MemoryStore) GetActiveSessions() []*Session {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var list []*Session
	for _, s := range m.sessions {
		if s.Status == "active" {
			list = append(list, s)
		}
	}
	return list
}

func (m *MemoryStore) GetActiveSessionByUsername(username string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, s := range m.sessions {
		if s.Status == "active" && s.Username == username {
			return s, nil
		}
	}
	return nil, ErrSessionNotFound
}

func (m *MemoryStore) GetActiveSessionByID(sessionID string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	s, exists := m.sessions[sessionID]
	if !exists || s.Status != "active" {
		return nil, ErrSessionNotFound
	}
	return s, nil
}

// CleanupStoppedSessions purges old stopped sessions from memory to prevent unbounded RAM growth (DoS/OOM)
func (m *MemoryStore) CleanupStoppedSessions(maxAge time.Duration) int {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	purged := 0
	for id, s := range m.sessions {
		if s.Status == "stopped" && !s.StopTime.IsZero() && now.Sub(s.StopTime) >= maxAge {
			delete(m.sessions, id)
			purged++
		}
	}
	return purged
}
