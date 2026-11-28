package radius_test

import (
	"testing"
	"time"

	"radius-core/internal/radius"
)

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
