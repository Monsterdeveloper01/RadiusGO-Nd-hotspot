package storage

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

type NullTime struct {
	Time  time.Time
	Valid bool
}

func (nt *NullTime) Scan(value interface{}) error {
	if value == nil {
		nt.Time, nt.Valid = time.Time{}, false
		return nil
	}
	nt.Valid = true
	switch v := value.(type) {
	case time.Time:
		nt.Time = v
		return nil
	case []byte:
		return nt.parseBytes(v)
	case string:
		return nt.parseBytes([]byte(v))
	}
	return fmt.Errorf("cannot scan %T into NullTime", value)
}

func (nt *NullTime) parseBytes(b []byte) error {
	s := string(b)
	layouts := []string{
		time.RFC3339,
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			nt.Time = t
			return nil
		}
	}
	return fmt.Errorf("unrecognized time format: %s", s)
}

func (nt NullTime) Value() (driver.Value, error) {
	if !nt.Valid {
		return nil, nil
	}
	return nt.Time, nil
}

// MySQLStore implements Store backed by Laravel's MySQL database
type MySQLStore struct {
	db       *sql.DB
	fallback *MemoryStore
	mu       sync.RWMutex
	sessions map[string]*Session
	events   *EventBuffer
}

func NewMySQLStore(dsn string) (*MySQLStore, error) {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open mysql: %w", err)
	}

	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(10)
	db.SetConnMaxLifetime(5 * time.Minute)
	db.SetConnMaxIdleTime(1 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("failed to ping mysql: %w", err)
	}

	slog.Info("Connected to MySQL database successfully")

	return &MySQLStore{
		db:       db,
		fallback: NewMemoryStore(),
		sessions: make(map[string]*Session),
		events:   NewEventBuffer(),
	}, nil
}

func (m *MySQLStore) Close() error {
	if m.db != nil {
		return m.db.Close()
	}
	return nil
}

// GetUser fetches voucher details directly from MySQL tables (vouchers & voucher_plans)
func (m *MySQLStore) GetUser(username string) (*User, error) {
	query := `
		SELECT 
			v.id,
			v.code,
			v.status,
			v.used_at,
			v.expires_at,
			COALESCE(v.mac_address, ''),
			COALESCE(vp.duration, ''),
			COALESCE(vp.speed_limit, ''),
			COALESCE(vp.upload_limit, ''),
			COALESCE(vp.download_limit, ''),
			COALESCE(vp.shared_users, 1),
			COALESCE(vp.use_goradius, 0)
		FROM vouchers v
		JOIN voucher_plans vp ON v.voucher_plan_id = vp.id
		WHERE v.code = ?
		LIMIT 1
	`

	var (
		id            int64
		code          string
		status        string
		usedAt        NullTime
		expiresAt     NullTime
		macAddress    string
		duration      string
		speedLimit    string
		uploadLimit   string
		downloadLimit string
		sharedUsers   int
		useGoRadius   int
	)

	err := m.db.QueryRow(query, username).Scan(
		&id,
		&code,
		&status,
		&usedAt,
		&expiresAt,
		&macAddress,
		&duration,
		&speedLimit,
		&uploadLimit,
		&downloadLimit,
		&sharedUsers,
		&useGoRadius,
	)

	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// Fallback to demo in-memory accounts if present (e.g. n1d842, go1234)
			if user, fbErr := m.fallback.GetUser(username); fbErr == nil {
				return user, nil
			}
			return nil, ErrUserNotFound
		}
		slog.Error("MySQL query error for voucher", "username", username, "err", err)
		return nil, err
	}

	// Only process vouchers explicitly designated for GoRADIUS
	if useGoRadius == 0 {
		slog.Warn("Voucher rejected: not configured for GoRADIUS", "code", code)
		return nil, ErrUserNotFound
	}

	// Status validation: must be sold, used, or available
	if status == "expired" {
		return nil, errors.New("voucher expired")
	}
	if status != "sold" && status != "used" && status != "available" {
		return nil, fmt.Errorf("voucher status is %s", status)
	}

	// Expiry check
	if expiresAt.Valid && time.Now().After(expiresAt.Time) {
		return nil, errors.New("voucher has expired")
	}

	// Calculate session timeout (remaining seconds if already used, otherwise plan duration)
	var sessionTimeout uint32
	planDurationSec := ParseDurationToSeconds(duration)

	if expiresAt.Valid {
		remaining := time.Until(expiresAt.Time).Seconds()
		if remaining <= 0 {
			return nil, errors.New("voucher duration exhausted")
		}
		sessionTimeout = uint32(remaining)
	} else {
		sessionTimeout = planDurationSec
	}

	// Rate limit formatting (e.g. "5M/5M")
	rateLimit := FormatRateLimit(speedLimit, uploadLimit, downloadLimit)

	if sharedUsers <= 0 {
		sharedUsers = 1
	}

	return &User{
		Username:       code,
		Password:       code, // In hotspot voucher mode, password == username
		RateLimit:      rateLimit,
		SessionTimeout: sessionTimeout,
		SharedUsers:    sharedUsers,
		MACAddress:     macAddress,
		IsActive:       true,
	}, nil
}

func (m *MySQLStore) StartSession(s *Session) error {
	m.mu.Lock()
	s.Status = "active"
	if s.StartTime.IsZero() {
		s.StartTime = time.Now()
	}
	s.LastUpdate = time.Now()
	m.sessions[s.SessionID] = s
	m.mu.Unlock()

	// Update voucher in MySQL: mark used_at and calculate expires_at if first time login
	planSecs := m.getPlanSecondsForVoucher(s.Username)
	if planSecs == 0 {
		planSecs = 3600 // Default 1 hour fallback
	}

	updateQuery := `
		UPDATE vouchers 
		SET status = 'used',
			used_at = NOW(),
			expires_at = DATE_ADD(NOW(), INTERVAL ? SECOND),
			mac_address = COALESCE(NULLIF(mac_address, ''), ?)
		WHERE code = ? AND used_at IS NULL
	`

	if _, err := m.db.Exec(updateQuery, planSecs, s.ClientMAC, s.Username); err != nil {
		slog.Warn("Failed to update voucher first login in MySQL", "code", s.Username, "err", err)
	}

	return nil
}

func (m *MySQLStore) getPlanSecondsForVoucher(code string) uint32 {
	var duration string
	query := `
		SELECT COALESCE(vp.duration, '')
		FROM vouchers v
		JOIN voucher_plans vp ON v.voucher_plan_id = vp.id
		WHERE v.code = ?
		LIMIT 1
	`
	if err := m.db.QueryRow(query, code).Scan(&duration); err == nil {
		return ParseDurationToSeconds(duration)
	}
	return 0
}

func (m *MySQLStore) UpdateSession(s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if sess, exists := m.sessions[s.SessionID]; exists {
		sess.BytesIn = s.BytesIn
		sess.BytesOut = s.BytesOut
		sess.SessionTime = s.SessionTime
		sess.LastUpdate = time.Now()
	} else {
		s.Status = "active"
		if s.StartTime.IsZero() {
			s.StartTime = time.Now()
		}
		s.LastUpdate = time.Now()
		m.sessions[s.SessionID] = s
	}
	return nil
}

func (m *MySQLStore) StopSession(sessionID string, bytesIn, bytesOut uint64, sessionTime uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if sess, exists := m.sessions[sessionID]; exists {
		sess.Status = "stopped"
		sess.BytesIn = bytesIn
		sess.BytesOut = bytesOut
		sess.SessionTime = sessionTime
		sess.StopTime = time.Now()
	}
	return nil
}

func (m *MySQLStore) GetActiveSessions() []*Session {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var active []*Session
	for _, sess := range m.sessions {
		if sess.Status == "active" {
			active = append(active, sess)
		}
	}
	return active
}

func (m *MySQLStore) GetActiveSessionByUsername(username string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, sess := range m.sessions {
		if sess.Username == username && sess.Status == "active" {
			return sess, nil
		}
	}
	return nil, ErrSessionNotFound
}

func (m *MySQLStore) GetActiveSessionByID(sessionID string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if sess, exists := m.sessions[sessionID]; exists && sess.Status == "active" {
		return sess, nil
	}
	return nil, ErrSessionNotFound
}

func (m *MySQLStore) CleanupStoppedSessions(maxAge time.Duration) int {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	purged := 0
	for id, sess := range m.sessions {
		if sess.Status == "stopped" && now.Sub(sess.StopTime) >= maxAge {
			delete(m.sessions, id)
			purged++
		}
	}
	return purged
}

func (m *MySQLStore) CountActiveSessionsForUser(username, clientMAC string) (int, bool) {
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

func (m *MySQLStore) RecordEvent(eventType, status, username, clientIP, message string) {
	m.events.Add(eventType, status, username, clientIP, message)
}

func (m *MySQLStore) GetRecentEvents(limit int) []*RadiusLog {
	return m.events.Recent(limit)
}

func (m *MySQLStore) RecordFraudIncident(dedupeKey, severity, title, message, technicalDetails string, payloadJSON string) {
	if !m.events.ShouldRecordFraud(dedupeKey) {
		return
	}

	m.events.Add("Fraud-Alert", "Failed", dedupeKey, "", title+": "+message)

	if payloadJSON == "" {
		payloadJSON = "{}"
	}

	// Insert into Laravel system_incidents table asynchronously so RADIUS UDP latency stays <1ms
	go func() {
		query := `
			INSERT INTO system_incidents (
				category, severity, title, message, technical_details, payload, action_type, status, created_at, updated_at
			) VALUES (
				'radius_fraud', ?, ?, ?, ?, ?, 'none', 'unresolved', NOW(), NOW()
			)
		`
		if _, err := m.db.Exec(query, severity, title, message, technicalDetails, payloadJSON); err != nil {
			slog.Warn("Failed to insert radius_fraud into system_incidents", "err", err)
		}
	}()
}

// NASRecord represents a router entry in Laravel's radius_clients table
type NASRecord struct {
	Name   string
	IP     string
	Secret string
}

// LoadNASClients loads registered NAS routers from Laravel's radius_clients table
func (m *MySQLStore) LoadNASClients() ([]NASRecord, error) {
	rows, err := m.db.Query(`SELECT COALESCE(name, ''), ip_address, shared_secret FROM radius_clients`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []NASRecord
	for rows.Next() {
		var r NASRecord
		if err := rows.Scan(&r.Name, &r.IP, &r.Secret); err == nil && r.IP != "" && r.Secret != "" {
			list = append(list, r)
		}
	}
	return list, nil
}
