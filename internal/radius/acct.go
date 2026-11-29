	package radius

import (
	"fmt"
	"log/slog"
	"net"

	"radius-core/internal/storage"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
)

// HandleAcct processes Accounting-Request (Port 1813) packets from MikroTik or other NAS
func HandleAcct(store storage.Store, voucherPattern string) radius.HandlerFunc {
	return func(w radius.ResponseWriter, r *radius.Request) {
		statusType := rfc2866.AcctStatusType_Get(r.Packet)
		sessionID := rfc2866.AcctSessionID_GetString(r.Packet)
		username := rfc2865.UserName_GetString(r.Packet)
		nasIP := rfc2865.NASIPAddress_Get(r.Packet)
		clientIP := rfc2865.FramedIPAddress_Get(r.Packet)
		macAddress := rfc2865.CallingStationID_GetString(r.Packet)

		bytesIn := uint64(rfc2866.AcctInputOctets_Get(r.Packet))
		bytesOut := uint64(rfc2866.AcctOutputOctets_Get(r.Packet))
		sessionTime := uint32(rfc2866.AcctSessionTime_Get(r.Packet))

		// If username does not match our voucher pattern, acknowledge and ignore
		if voucherPattern != "" && !MatchVoucher(voucherPattern, username) {
			response := r.Response(radius.CodeAccountingResponse)
			_ = w.Write(response)
			return
		}

		nasIPStr := ""
		if nasIP != nil {
			nasIPStr = nasIP.String()
		} else {
			remoteIP, _, _ := net.SplitHostPort(r.RemoteAddr.String())
			nasIPStr = remoteIP
		}

		clientIPStr := ""
		if clientIP != nil {
			clientIPStr = clientIP.String()
		}

		switch statusType {
		case rfc2866.AcctStatusType_Value_Start:
			slog.Info("Accounting-Start",
				"session_id", sessionID,
				"username", username,
				"ip", clientIPStr,
				"mac", macAddress,
			)
			_ = store.StartSession(&storage.Session{
				SessionID: sessionID,
				Username:  username,
				NASIP:     nasIPStr,
				ClientIP:  clientIPStr,
				ClientMAC: macAddress,
			})
			store.RecordEvent("Accounting-Start", "Success", username, nasIPStr, fmt.Sprintf("Session %s started (MAC: %s, IP: %s)", sessionID, macAddress, clientIPStr))

		case rfc2866.AcctStatusType_Value_InterimUpdate:
			slog.Debug("Accounting-Interim-Update",
				"session_id", sessionID,
				"username", username,
				"bytes_in", bytesIn,
				"bytes_out", bytesOut,
				"duration", sessionTime,
			)
			_ = store.UpdateSession(&storage.Session{
				SessionID:   sessionID,
				Username:    username,
				BytesIn:     bytesIn,
				BytesOut:    bytesOut,
				SessionTime: sessionTime,
			})

		case rfc2866.AcctStatusType_Value_Stop:
			slog.Info("Accounting-Stop",
				"session_id", sessionID,
				"username", username,
				"total_in", bytesIn,
				"total_out", bytesOut,
				"total_duration", sessionTime,
			)
			_ = store.StopSession(sessionID, bytesIn, bytesOut, sessionTime)
			store.RecordEvent("Accounting-Stop", "Success", username, nasIPStr, fmt.Sprintf("Session %s stopped (Duration: %ds)", sessionID, sessionTime))
		}

		// Always reply with Accounting-Response
		response := r.Response(radius.CodeAccountingResponse)
		_ = w.Write(response)
	}
}
