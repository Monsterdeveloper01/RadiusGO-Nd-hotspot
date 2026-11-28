package radius

import (
	"log/slog"
	"net"

	"radius-core/internal/nas"
	"radius-core/internal/storage"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
)

const (
	VendorMikrotik        uint32 = 14988
	MikrotikRateLimitType byte   = 8
)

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
func HandleAuth(store storage.Store, nasMgr *nas.Manager) radius.HandlerFunc {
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

		user, err := store.GetUser(username)
		if err != nil || !user.IsActive {
			slog.Warn("Access-Reject: Invalid user or inactive", "username", username)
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
				reject := r.Response(radius.CodeAccessReject)
				_ = rfc2865.ReplyMessage_AddString(reject, "Invalid password")
				_ = w.Write(reject)
				return
			}
		}

		// Authentication SUCCESS -> Build Access-Accept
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
