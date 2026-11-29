package storage

import (
	"errors"
	"time"
)

var (
	ErrUserNotFound    = errors.New("user not found")
	ErrSessionNotFound = errors.New("session not found")
)

// User represents a voucher or hotspot subscriber account
type User struct {
	Username       string `json:"username"`
	Password       string `json:"password"`
	RateLimit      string `json:"rate_limit"`      // e.g. "5M/5M" (Mikrotik-Rate-Limit)
	SessionTimeout uint32 `json:"session_timeout"` // in seconds
	SharedUsers    int    `json:"shared_users"`    // Max concurrent devices allowed (default 1)
	MACAddress     string `json:"mac_address"`     // Bound MAC if any
	IsActive       bool   `json:"is_active"`
}

// Session represents an active or past RADIUS accounting session
type Session struct {
	SessionID   string    `json:"session_id"`
	Username    string    `json:"username"`
	NASIP       string    `json:"nas_ip"`
	ClientIP    string    `json:"client_ip"`
	ClientMAC   string    `json:"client_mac"`
	StartTime   time.Time `json:"start_time"`
	LastUpdate  time.Time `json:"last_update"`
	StopTime    time.Time `json:"stop_time,omitempty"`
	BytesIn     uint64    `json:"bytes_in"`  // Upload
	BytesOut    uint64    `json:"bytes_out"` // Download
	SessionTime uint32    `json:"session_time"`
	Status      string    `json:"status"` // "active", "stopped"
}

// RadiusLog represents an AAA or security event for telemetry
type RadiusLog struct {
	ID        int64     `json:"id"`
	Type      string    `json:"type"`
	Status    string    `json:"status"`
	Username  string    `json:"username"`
	ClientIP  string    `json:"client_ip"`
	Message   string    `json:"message"`
	CreatedAt time.Time `json:"created_at"`
}

// Store defines the interface for RADIUS AAA storage (in-memory, Redis, MySQL)
type Store interface {
	GetUser(username string) (*User, error)
	StartSession(s *Session) error
	UpdateSession(s *Session) error
	StopSession(sessionID string, bytesIn, bytesOut uint64, sessionTime uint32) error
	GetActiveSessions() []*Session
	GetActiveSessionByUsername(username string) (*Session, error)
	GetActiveSessionByID(sessionID string) (*Session, error)
	CountActiveSessionsForUser(username, clientMAC string) (int, bool)
	CleanupStoppedSessions(maxAge time.Duration) int
	RecordEvent(eventType, status, username, clientIP, message string)
	GetRecentEvents(limit int) []*RadiusLog
	RecordFraudIncident(dedupeKey, severity, title, message, technicalDetails string, payloadJSON string)
}
