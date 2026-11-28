package radius

import (
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"radius-core/internal/nas"
	"radius-core/internal/storage"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
)

const (
	VendorMikrotik        uint32 = 14988
	MikrotikRateLimitType byte   = 8
)

type attemptTracker struct {
	count       int
	firstFailed time.Time
}

// AuthRateLimiter mitigates brute-force attacks on voucher codes (in-memory sliding window)
type AuthRateLimiter struct {
	mu       sync.Mutex
	attempts map[string]*attemptTracker
	maxTries int
	window   time.Duration
}

func NewAuthRateLimiter(maxTries int, window time.Duration) *AuthRateLimiter {
	return &AuthRateLimiter{
		attempts: make(map[string]*attemptTracker),
		maxTries: maxTries,
		window:   window,
	}
}

func (l *AuthRateLimiter) IsLocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	att, exists := l.attempts[key]
	if !exists {
		return false
	}
	if time.Since(att.firstFailed) > l.window {
		delete(l.attempts, key)
		return false
	}
	return att.count >= l.maxTries
}

func (l *AuthRateLimiter) RecordFailure(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	att, exists := l.attempts[key]
	if !exists || time.Since(att.firstFailed) > l.window {
		l.attempts[key] = &attemptTracker{
			count:       1,
			firstFailed: time.Now(),
		}
		return
	}
	att.count++
}

func (l *AuthRateLimiter) RecordSuccess(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
}

// AddMikrotikRateLimit appends a Mikrotik-Rate-Limit VSA (e.g. "5M/5M") to the response packet
func AddMikrotikRateLimit(p *radius.Packet, rateLimit string) error {
	strAttr, err := radius.NewString(rateLimit)
	if err != nil {
		return err
	}
	tlv, err := radius.NewTLV(MikrotikRateLimitType, strAttr)
	if err != nil {
		return err
	}
	vsa, err := radius.NewVendorSpecific(VendorMikrotik, tlv)
	if err != nil {
		return err
	}
	p.Add(rfc2865.VendorSpecific_Type, vsa)
	return nil
}

// HandleAuth processes Access-Request (Port 1812) packets from MikroTik or other NAS
func HandleAuth(store storage.Store, nasMgr *nas.Manager, voucherPrefix string) radius.HandlerFunc {
	// Rate limit: max 10 failed login attempts per username/NAS within 1 minute
	rateLimiter := NewAuthRateLimiter(10, 1*time.Minute)

	return func(w radius.ResponseWriter, r *radius.Request) {
		username := rfc2865.UserName_GetString(r.Packet)
		clientIP, _, _ := net.SplitHostPort(r.RemoteAddr.String())

		slog.Info("Access-Request received",
			"username", username,
			"nas_ip", clientIP,
		)

		if username == "" {
			slog.Warn("Access-Request missing User-Name", "remote", r.RemoteAddr)
			reject := r.Response(radius.CodeAccessReject)
			_ = rfc2865.ReplyMessage_AddString(reject, "Missing User-Name")
			_ = w.Write(reject)
			return
		}

		// Prefix Validation: Only handle vouchers starting with configured prefix (e.g. "go1234", "goa234")
		if voucherPrefix != "" {
			cleanUser := strings.ToLower(strings.TrimSpace(username))
			cleanPrefix := strings.ToLower(strings.TrimSpace(voucherPrefix))
			if !strings.HasPrefix(cleanUser, cleanPrefix) {
				slog.Warn("Access-Reject: Non-matching voucher prefix", "username", username, "expected_prefix", voucherPrefix)
				reject := r.Response(radius.CodeAccessReject)
				_ = rfc2865.ReplyMessage_AddString(reject, fmt.Sprintf("Voucher must start with prefix '%s'", voucherPrefix))
				_ = w.Write(reject)
				return
			}
		}

		rateKey := fmt.Sprintf("%s@%s", username, clientIP)
		if rateLimiter.IsLocked(rateKey) {
			slog.Warn("Access-Reject: Brute-force rate limit active", "username", username, "nas", clientIP)
			reject := r.Response(radius.CodeAccessReject)
			_ = rfc2865.ReplyMessage_AddString(reject, "Too many failed attempts. Cooldown 1 minute.")
			_ = w.Write(reject)
			return
		}

		user, err := store.GetUser(username)
		if err != nil || !user.IsActive {
			slog.Warn("Access-Reject: Invalid user or inactive", "username", username)
			rateLimiter.RecordFailure(rateKey)
			reject := r.Response(radius.CodeAccessReject)
			_ = rfc2865.ReplyMessage_AddString(reject, "Voucher invalid or expired")
			_ = w.Write(reject)
			return
		}

		// Verify PAP Password if present using the secret for this specific NAS
		passwordAttr := rfc2865.UserPassword_Get(r.Packet)
		if len(passwordAttr) > 0 {
			secret := nasMgr.GetSecretForNAS(clientIP)
			decryptedPassword, err := radius.UserPassword(passwordAttr, secret, r.Packet.Authenticator[:])
			if err != nil || string(decryptedPassword) != user.Password {
				slog.Warn("Access-Reject: Password mismatch", "username", username)
				rateLimiter.RecordFailure(rateKey)
				reject := r.Response(radius.CodeAccessReject)
				_ = rfc2865.ReplyMessage_AddString(reject, "Invalid password")
				_ = w.Write(reject)
				return
			}
		}

		// Authentication SUCCESS -> Reset rate limiter counter
		rateLimiter.RecordSuccess(rateKey)

		// Build Access-Accept
		accept := r.Response(radius.CodeAccessAccept)

		// 1. Set Session Timeout if configured
		if user.SessionTimeout > 0 {
			_ = rfc2865.SessionTimeout_Add(accept, rfc2865.SessionTimeout(user.SessionTimeout))
		}

		// 2. Set MikroTik Rate-Limit (Bandwidth speed) if configured
		if user.RateLimit != "" {
			if err := AddMikrotikRateLimit(accept, user.RateLimit); err != nil {
				slog.Error("Failed to add Mikrotik-Rate-Limit VSA", "err", err)
			}
		}

		slog.Info("Access-Accept granted",
			"username", username,
			"rate_limit", user.RateLimit,
			"timeout_sec", user.SessionTimeout,
		)

		_ = w.Write(accept)
	}
}
