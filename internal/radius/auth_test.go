package radius_test

import (
	"testing"
	"time"

	"radius-core/internal/radius"
)

func TestPrefixValidation(t *testing.T) {
	tests := []struct {
		pattern  string
		username string
		valid    bool
	}{
		// Pattern n#d###
		{"n#d###", "n1d842", true},
		{"n#d###", "nad992", true},
		{"n#d###", "N1D842", true},
		{"n#d###", "123456", false},
		{"n#d###", "rl_user", false},
		{"n#d###", "admin", false},

		// Legacy go prefix
		{"go", "go1234", true},
		{"go", "goa234", true},
		{"go", "GO9988", true},
		{"go", "Go_Fast", true},
		{"go", "123456", false},
	}

	for _, tt := range tests {
		match := radius.MatchVoucher(tt.pattern, tt.username)
		if match != tt.valid {
			t.Errorf("pattern %s with username %s: expected %v, got %v", tt.pattern, tt.username, tt.valid, match)
		}
	}
}

func TestAuthRateLimiter(t *testing.T) {
	// Limiter: max 3 attempts within 100ms
	limiter := radius.NewAuthRateLimiter(3, 100*time.Millisecond)

	key := "voucher123@10.80.80.1"

	// Initial state: not locked
	if limiter.IsLocked(key) {
		t.Fatal("expected not locked initially")
	}

	// 1st failure
	limiter.RecordFailure(key)
	if limiter.IsLocked(key) {
		t.Fatal("expected not locked after 1st failure")
	}

	// 2nd failure
	limiter.RecordFailure(key)
	if limiter.IsLocked(key) {
		t.Fatal("expected not locked after 2nd failure")
	}

	// 3rd failure -> now locked!
	limiter.RecordFailure(key)
	if !limiter.IsLocked(key) {
		t.Fatal("expected locked after 3rd failure")
	}

	// Success clears lock
	limiter.RecordSuccess(key)
	if limiter.IsLocked(key) {
		t.Fatal("expected unlocked after success")
	}

	// Wait for window expiration
	limiter.RecordFailure(key)
	limiter.RecordFailure(key)
	limiter.RecordFailure(key)
	if !limiter.IsLocked(key) {
		t.Fatal("expected locked")
	}
	time.Sleep(120 * time.Millisecond)
	if limiter.IsLocked(key) {
		t.Fatal("expected expired lock to reset automatically")
	}
}
