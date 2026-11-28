package radius

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
)

// DisconnectOptions contains parameters used to identify the user session to terminate on MikroTik
type DisconnectOptions struct {
	NASIP     string // MikroTik Router IP
	CoAPort   int    // MikroTik CoA incoming port, default 3799
	Secret    []byte // NAS shared secret
	Username  string // Voucher / user username
	SessionID string // Acct-Session-Id from accounting
	FramedIP  string // User assigned IP address
}

// SendDisconnectRequest sends an RFC 3576 / RFC 5176 Packet of Disconnect (PoD) to MikroTik
func SendDisconnectRequest(ctx context.Context, opts DisconnectOptions) error {
	if opts.NASIP == "" {
		return fmt.Errorf("missing NAS IP for Disconnect-Request")
	}
	if opts.CoAPort <= 0 {
		opts.CoAPort = 3799
	}
	if len(opts.Secret) == 0 {
		return fmt.Errorf("missing NAS shared secret for Disconnect-Request")
	}

	packet := radius.New(radius.CodeDisconnectRequest, opts.Secret)

	// Add identifying attributes per RFC 3576
	if opts.Username != "" {
		_ = rfc2865.UserName_AddString(packet, opts.Username)
	}
	if opts.SessionID != "" {
		_ = rfc2866.AcctSessionID_AddString(packet, opts.SessionID)
	}
	if opts.FramedIP != "" {
		ip := net.ParseIP(opts.FramedIP)
		if ip != nil {
			_ = rfc2865.FramedIPAddress_Add(packet, ip)
		}
	}

	targetAddr := fmt.Sprintf("%s:%d", opts.NASIP, opts.CoAPort)
	slog.Info("Sending Disconnect-Request (PoD) to NAS",
		"target", targetAddr,
		"username", opts.Username,
		"session_id", opts.SessionID,
	)

	timeoutCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	response, err := radius.Exchange(timeoutCtx, packet, targetAddr)
	if err != nil {
		return fmt.Errorf("disconnect request to %s timed out or failed: %w", targetAddr, err)
	}

	switch response.Code {
	case radius.CodeDisconnectACK:
		slog.Info("Disconnect-ACK received: User session successfully terminated on NAS",
			"target", targetAddr,
			"username", opts.Username,
		)
		return nil

	case radius.CodeDisconnectNAK:
		slog.Warn("Disconnect-NAK received: NAS rejected disconnect (session not found or error)",
			"target", targetAddr,
			"username", opts.Username,
		)
		return fmt.Errorf("mikrotik rejected Disconnect-Request (Disconnect-NAK)")

	default:
		return fmt.Errorf("unexpected RADIUS response code: %v", response.Code)
	}
}
