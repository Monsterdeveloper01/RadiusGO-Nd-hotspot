package storage_test

import (
	"testing"

	"radius-core/internal/storage"
)

func TestMemoryStore_UserAndSession(t *testing.T) {
	store := storage.NewMemoryStore()

	// 1. Get user
	user, err := store.GetUser("n1d842")
	if err != nil {
		t.Fatalf("expected user n1d842, got err: %v", err)
	}
	if user.RateLimit != "5M/5M" {
		t.Fatalf("expected 5M/5M, got %s", user.RateLimit)
	}

	// 2. Start session
	sess := &storage.Session{
		SessionID: "sess-001",
		Username:  "n1d842",
		NASIP:     "10.80.80.1",
		ClientIP:  "192.168.88.50",
	}
	if err := store.StartSession(sess); err != nil {
		t.Fatalf("failed to start session: %v", err)
	}

	// 3. Find active session by username
	found, err := store.GetActiveSessionByUsername("n1d842")
	if err != nil || found.SessionID != "sess-001" {
		t.Fatalf("expected to find active session by username, got: %v, err: %v", found, err)
	}

	// 4. Find active session by ID
	foundID, err := store.GetActiveSessionByID("sess-001")
	if err != nil || foundID.Username != "n1d842" {
		t.Fatalf("expected to find active session by ID, got: %v, err: %v", foundID, err)
	}

	// 5. Stop session
	if err := store.StopSession("sess-001", 1000, 2000, 300); err != nil {
		t.Fatalf("failed to stop session: %v", err)
	}

	// 6. Should no longer be active
	_, err = store.GetActiveSessionByUsername("n1d842")
	if err != storage.ErrSessionNotFound {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}

	// 7. Test Cleanup of stopped sessions (cleanup sessions stopped > 0 duration)
	purged := store.CleanupStoppedSessions(0)
	if purged != 1 {
		t.Fatalf("expected 1 purged session, got %d", purged)
	}

	// 8. Test CountActiveSessionsForUser (multi-login prevention)
	_ = store.StartSession(&storage.Session{
		SessionID: "sess-device-a",
		Username:  "n1d842",
		ClientMAC: "AA:BB:CC:11:22:33",
		Status:    "active",
	})

	count, sameDevice := store.CountActiveSessionsForUser("n1d842", "aa-bb-cc-11-22-33")
	if count != 1 || !sameDevice {
		t.Fatalf("expected count 1 and sameDevice true for reconnecting device, got %d, %v", count, sameDevice)
	}

	countDiff, sameDeviceDiff := store.CountActiveSessionsForUser("n1d842", "DD:EE:FF:44:55:66")
	if countDiff != 1 || sameDeviceDiff {
		t.Fatalf("expected count 1 and sameDevice false for different device, got %d, %v", countDiff, sameDeviceDiff)
	}
}
