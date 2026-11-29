package storage

import (
	"sync"
	"time"
)

type MemoryStore struct {
	mu       sync.RWMutex
	users    map[string]*User
	sessions map[string]*Session
	events   *EventBuffer
}

func NewMemoryStore() *MemoryStore {
	store := &MemoryStore{
		users:    make(map[string]*User),
		sessions: make(map[string]*Session),
		events:   NewEventBuffer(),
	}

	// Pre-seed demo vouchers for immediate testing (using 'n#d###' pattern, username == password)
	store.users["n1d842"] = &User{
		Username:       "n1d842",
		Password:       "n1d842",
		RateLimit:      "5M/5M",
		SessionTimeout: 3600, // 1 hour
		SharedUsers:    1,
		IsActive:       true,
	}
	store.users["nad992"] = &User{
		Username:       "nad992",
		Password:       "nad992",
		RateLimit:      "10M/10M",
		SessionTimeout: 7200, // 2 hours
		SharedUsers:    1,
		IsActive:       true,
	}
	store.users["n8dvip"] = &User{
		Username:       "n8dvip",
		Password:       "n8dvip",
		RateLimit:      "20M/20M",
		SessionTimeout: 86400, // 24 hours
		SharedUsers:    1,
		IsActive:       true,
	}
	// Backward compatible voucher
	store.users["go1234"] = &User{
		Username:       "go1234",
		Password:       "go1234",
		RateLimit:      "5M/5M",
		SessionTimeout: 3600,
		SharedUsers:    1,
		IsActive:       true,
	}

	return store
}

func (m *MemoryStore) AddUser(u *User) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.users[u.Username] = u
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

func (m *MemoryStore) CountActiveSessionsForUser(username, clientMAC string) (int, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	normMAC := NormalizeMAC(clientMAC)
	count := 0
	sameDevice := false

	for _, s := range m.sessions {
		if s.Username == username && s.Status == "active" {
			count++
			if normMAC != "" && NormalizeMAC(s.ClientMAC) == normMAC {
				sameDevice = true
			}
		}
	}
	return count, sameDevice
}

func (m *MemoryStore) RecordEvent(eventType, status, username, clientIP, message string) {
	m.events.Add(eventType, status, username, clientIP, message)
}

func (m *MemoryStore) GetRecentEvents(limit int) []*RadiusLog {
	return m.events.Recent(limit)
}

func (m *MemoryStore) RecordFraudIncident(dedupeKey, severity, title, message, technicalDetails string, payloadJSON string) {
	if m.events.ShouldRecordFraud(dedupeKey) {
		m.events.Add("Fraud-Alert", "Failed", dedupeKey, "", title+": "+message)
	}
}
