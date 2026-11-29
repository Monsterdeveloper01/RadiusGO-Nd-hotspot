package radius

import (
	"fmt"
	"log/slog"
	"net"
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

	now := time.Now()
	if len(l.attempts) > 1000 {
		for k, v := range l.attempts {
			if now.Sub(v.firstFailed) > l.window {
				delete(l.attempts, k)
			}
		}
	}

	att, exists := l.attempts[key]
	if !exists || now.Sub(att.firstFailed) > l.window {
		l.attempts[key] = &attemptTracker{
			count:       1,
			firstFailed: now,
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
func HandleAuth(store storage.Store, nasMgr *nas.Manager, voucherPattern string) radius.HandlerFunc {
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

		// Voucher Pattern Validation: Only handle vouchers matching configured pattern (e.g. "n#d###", "go")
		if voucherPattern != "" && !MatchVoucher(voucherPattern, username) {
			slog.Warn("Access-Reject: Non-matching voucher pattern", "username", username, "expected_pattern", voucherPattern)
			reject := r.Response(radius.CodeAccessReject)
			_ = rfc2865.ReplyMessage_AddString(reject, fmt.Sprintf("Voucher does not match pattern '%s'", voucherPattern))
			_ = w.Write(reject)
			return
		}

		rateKey := fmt.Sprintf("%s@%s", username, clientIP)
		if rateLimiter.IsLocked(rateKey) {
			slog.Warn("Access-Reject: Brute-force rate limit active", "username", username, "nas", clientIP)
			store.RecordEvent("Access-Reject", "Failed", username, clientIP, "Brute-force cooldown active (1 min)")
			store.RecordFraudIncident(
				"bruteforce:"+rateKey,
				"critical",
				"GoRADIUS: Percobaan Brute-Force Voucher",
				fmt.Sprintf("Terdeteksi 10+ kali percobaan login gagal berturut-turut untuk kode '%s' melalui NAS %s.", username, clientIP),
				fmt.Sprintf("Username: %s | NAS IP: %s", username, clientIP),
				fmt.Sprintf(`{"username":%q,"nas_ip":%q,"type":"brute_force"}`, username, clientIP),
			)
			reject := r.Response(radius.CodeAccessReject)
			_ = rfc2865.ReplyMessage_AddString(reject, "Too many failed attempts. Cooldown 1 minute.")
			_ = w.Write(reject)
			return
		}

		user, err := store.GetUser(username)
		if err != nil || !user.IsActive {
			slog.Warn("Access-Reject: Invalid user or inactive", "username", username)
			rateLimiter.RecordFailure(rateKey)
			store.RecordEvent("Access-Reject", "Failed", username, clientIP, "Voucher invalid or expired")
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
			if err != nil {
				slog.Warn("Access-Reject: Password decryption error", "username", username, "err", err)
				rateLimiter.RecordFailure(rateKey)
				reject := r.Response(radius.CodeAccessReject)
				_ = rfc2865.ReplyMessage_AddString(reject, "Invalid password")
				_ = w.Write(reject)
				return
			}

			// Hotspot Voucher Login Mode:
			// In MikroTik hotspot vouchers, users typically log in with username == password.
			// If user.Password is empty in the store, password must match username.
			// If user.Password is set, we accept either user.Password OR username (voucher mode).
			passStr := string(decryptedPassword)
			passwordMatches := false
			if user.Password == "" {
				passwordMatches = (passStr == user.Username)
			} else {
				passwordMatches = (passStr == user.Password || passStr == user.Username)
			}

			if !passwordMatches {
				slog.Warn("Access-Reject: Password mismatch", "username", username)
				rateLimiter.RecordFailure(rateKey)
				store.RecordEvent("Access-Reject", "Failed", username, clientIP, "Invalid password")
				reject := r.Response(radius.CodeAccessReject)
				_ = rfc2865.ReplyMessage_AddString(reject, "Invalid password")
				_ = w.Write(reject)
				return
			}
		}

		// Multi-Login / Shared-Users Enforcement
		clientMAC := rfc2865.CallingStationID_GetString(r.Packet)
		maxUsers := user.SharedUsers
		if maxUsers <= 0 {
			maxUsers = 1
		}

		activeCount, isSameDeviceActive := store.CountActiveSessionsForUser(username, clientMAC)
		if activeCount >= maxUsers && !isSameDeviceActive {
			slog.Warn("Access-Reject: Shared users limit exceeded",
				"username", username,
				"client_mac", clientMAC,
				"active_count", activeCount,
				"max_users", maxUsers,
			)
			rateLimiter.RecordFailure(rateKey)
			store.RecordEvent("Fraud-Blocked", "Failed", username, clientIP, fmt.Sprintf("Multi-login blocked from MAC %s (max %d device)", clientMAC, maxUsers))
			store.RecordFraudIncident(
				fmt.Sprintf("multilogin:%s:%s", username, clientMAC),
				"warning",
				"GoRADIUS: Voucher Dipakai Multi-Device (Sharing)",
				fmt.Sprintf("Voucher '%s' sedang aktif dipakai perangkat lain, lalu dicoba login ulang dari MAC %s (batas: %d device).", username, clientMAC, maxUsers),
				fmt.Sprintf("Voucher: %s | Blocked MAC: %s | Active Sessions: %d | Max Allowed: %d | NAS: %s", username, clientMAC, activeCount, maxUsers, clientIP),
				fmt.Sprintf(`{"username":%q,"blocked_mac":%q,"active_count":%d,"max_users":%d,"nas_ip":%q,"type":"multi_login"}`, username, clientMAC, activeCount, maxUsers, clientIP),
			)
			reject := r.Response(radius.CodeAccessReject)
			_ = rfc2865.ReplyMessage_AddString(reject, fmt.Sprintf("Voucher in use on another device (max %d device)", maxUsers))
			_ = w.Write(reject)
			return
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
		store.RecordEvent("Access-Accept", "Success", username, clientIP, fmt.Sprintf("Login granted (Rate: %s, Timeout: %ds)", user.RateLimit, user.SessionTimeout))

		_ = w.Write(accept)
	}
}
