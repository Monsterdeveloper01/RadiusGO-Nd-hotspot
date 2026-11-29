package radius

import (
	"bytes"
	"net"
	"testing"

	"radius-core/internal/nas"
	"radius-core/internal/storage"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
)

type mockResponseWriter struct {
	response *radius.Packet
}

func (m *mockResponseWriter) Write(packet *radius.Packet) error {
	m.response = packet
	return nil
}

func TestRadius_FullAuthAndAcctFlow(t *testing.T) {
	memStore := storage.NewMemoryStore()
	nasMgr := nas.NewManager([]byte("testing123"), true)
	pattern := "n#d###"

	// Add test voucher to memory store
	memStore.AddUser(&storage.User{
		Username:       "n8d492",
		Password:       "n8d492",
		RateLimit:      "10M/10M",
		SessionTimeout: 7200,
		SharedUsers:    1,
		IsActive:       true,
	})

	authHandler := HandleAuth(memStore, nasMgr, pattern)
	acctHandler := HandleAcct(memStore, pattern)

	remoteAddr, _ := net.ResolveUDPAddr("udp", "192.168.88.1:54321")

	// -------------------------------------------------------------
	// 1. Valid Access-Request for n8d492 -> CodeAccessAccept
	// -------------------------------------------------------------
	t.Run("ValidVoucher_AccessAccept", func(t *testing.T) {
		reqPacket := radius.New(radius.CodeAccessRequest, []byte("testing123"))
		_ = rfc2865.UserName_AddString(reqPacket, "n8d492")
		_ = rfc2865.CallingStationID_AddString(reqPacket, "AA:BB:CC:11:22:33")

		// Encrypt PAP password (n8d492 padded to 16 bytes per RFC 2865)
		paddedPass := make([]byte, 16)
		copy(paddedPass, []byte("n8d492"))
		encPass, err := radius.UserPassword(paddedPass, []byte("testing123"), reqPacket.Authenticator[:])
		if err != nil {
			t.Fatalf("Failed to encrypt password: %v", err)
		}
		_ = rfc2865.UserPassword_Add(reqPacket, encPass)

		w := &mockResponseWriter{}
		req := &radius.Request{
			Packet:     reqPacket,
			RemoteAddr: remoteAddr,
		}

		authHandler(w, req)

		if w.response == nil {
			t.Fatal("Expected response packet, got nil")
		}
		if w.response.Code != radius.CodeAccessAccept {
			t.Fatalf("Expected Access-Accept, got %v", w.response.Code)
		}

		// Check SessionTimeout
		timeout := rfc2865.SessionTimeout_Get(w.response)
		if timeout != 7200 {
			t.Errorf("Expected Session-Timeout 7200, got %d", timeout)
		}
	})

	// -------------------------------------------------------------
	// 2. Non-matching pattern voucher (e.g. "guest123") -> CodeAccessReject
	// -------------------------------------------------------------
	t.Run("NonMatchingPattern_AccessReject", func(t *testing.T) {
		reqPacket := radius.New(radius.CodeAccessRequest, []byte("testing123"))
		_ = rfc2865.UserName_AddString(reqPacket, "guest123")
		_ = rfc2865.CallingStationID_AddString(reqPacket, "AA:BB:CC:11:22:33")

		w := &mockResponseWriter{}
		req := &radius.Request{
			Packet:     reqPacket,
			RemoteAddr: remoteAddr,
		}

		authHandler(w, req)

		if w.response == nil {
			t.Fatal("Expected response packet, got nil")
		}
		if w.response.Code != radius.CodeAccessReject {
			t.Fatalf("Expected Access-Reject for non-matching pattern, got %v", w.response.Code)
		}
	})

	// -------------------------------------------------------------
	// 3. Accounting Start for Device 1 (MAC AA:BB:CC:11:22:33)
	// -------------------------------------------------------------
	t.Run("AccountingStart_Device1", func(t *testing.T) {
		acctPacket := radius.New(radius.CodeAccountingRequest, []byte("testing123"))
		_ = rfc2866.AcctStatusType_Add(acctPacket, rfc2866.AcctStatusType_Value_Start)
		_ = rfc2866.AcctSessionID_AddString(acctPacket, "sess-1001")
		_ = rfc2865.UserName_AddString(acctPacket, "n8d492")
		_ = rfc2865.CallingStationID_AddString(acctPacket, "AA:BB:CC:11:22:33")

		w := &mockResponseWriter{}
		req := &radius.Request{
			Packet:     acctPacket,
			RemoteAddr: remoteAddr,
		}

		acctHandler(w, req)

		if w.response == nil || w.response.Code != radius.CodeAccountingResponse {
			t.Fatalf("Expected Accounting-Response, got %v", w.response)
		}

		// Verify session is active
		count, sameDevice := memStore.CountActiveSessionsForUser("n8d492", "AA:BB:CC:11:22:33")
		if count != 1 || !sameDevice {
			t.Errorf("Expected 1 active session, sameDevice=true, got count=%d sameDevice=%v", count, sameDevice)
		}
	})

	// -------------------------------------------------------------
	// 4. Reconnect from Device 1 -> Allowed (Access-Accept)
	// -------------------------------------------------------------
	t.Run("Reconnect_Device1_Allowed", func(t *testing.T) {
		reqPacket := radius.New(radius.CodeAccessRequest, []byte("testing123"))
		_ = rfc2865.UserName_AddString(reqPacket, "n8d492")
		_ = rfc2865.CallingStationID_AddString(reqPacket, "AA:BB:CC:11:22:33")

		w := &mockResponseWriter{}
		req := &radius.Request{
			Packet:     reqPacket,
			RemoteAddr: remoteAddr,
		}

		authHandler(w, req)

		if w.response == nil || w.response.Code != radius.CodeAccessAccept {
			t.Fatalf("Expected Access-Accept on reconnect from same device, got %v", w.response.Code)
		}
	})

	// -------------------------------------------------------------
	// 5. Multi-login attempt from Device 2 (MAC DD:EE:FF:44:55:66) -> Access-Reject
	// -------------------------------------------------------------
	t.Run("MultiLogin_Device2_Blocked", func(t *testing.T) {
		reqPacket := radius.New(radius.CodeAccessRequest, []byte("testing123"))
		_ = rfc2865.UserName_AddString(reqPacket, "n8d492")
		_ = rfc2865.CallingStationID_AddString(reqPacket, "DD:EE:FF:44:55:66")

		w := &mockResponseWriter{}
		req := &radius.Request{
			Packet:     reqPacket,
			RemoteAddr: remoteAddr,
		}

		authHandler(w, req)

		if w.response == nil || w.response.Code != radius.CodeAccessReject {
			t.Fatalf("Expected Access-Reject for second device multi-login, got %v", w.response)
		}

		replyMsg := rfc2865.ReplyMessage_GetString(w.response)
		if !bytes.Contains([]byte(replyMsg), []byte("another device")) {
			t.Errorf("Expected reject message to mention another device, got: %s", replyMsg)
		}
	})

	// -------------------------------------------------------------
	// 6. Accounting Stop for Device 1
	// -------------------------------------------------------------
	t.Run("AccountingStop_Device1", func(t *testing.T) {
		acctPacket := radius.New(radius.CodeAccountingRequest, []byte("testing123"))
		_ = rfc2866.AcctStatusType_Add(acctPacket, rfc2866.AcctStatusType_Value_Stop)
		_ = rfc2866.AcctSessionID_AddString(acctPacket, "sess-1001")
		_ = rfc2865.UserName_AddString(acctPacket, "n8d492")
		_ = rfc2866.AcctInputOctets_Add(acctPacket, 50000)
		_ = rfc2866.AcctOutputOctets_Add(acctPacket, 150000)
		_ = rfc2866.AcctSessionTime_Add(acctPacket, 1800)

		w := &mockResponseWriter{}
		req := &radius.Request{
			Packet:     acctPacket,
			RemoteAddr: remoteAddr,
		}

		acctHandler(w, req)

		if w.response == nil || w.response.Code != radius.CodeAccountingResponse {
			t.Fatalf("Expected Accounting-Response, got %v", w.response)
		}

		// Verify 0 active sessions
		count, _ := memStore.CountActiveSessionsForUser("n8d492", "DD:EE:FF:44:55:66")
		if count != 0 {
			t.Errorf("Expected 0 active sessions after stop, got %d", count)
		}
	})

	// -------------------------------------------------------------
	// 7. Device 2 can now login after Device 1 stopped
	// -------------------------------------------------------------
	t.Run("Device2_Login_AfterStop_Allowed", func(t *testing.T) {
		reqPacket := radius.New(radius.CodeAccessRequest, []byte("testing123"))
		_ = rfc2865.UserName_AddString(reqPacket, "n8d492")
		_ = rfc2865.CallingStationID_AddString(reqPacket, "DD:EE:FF:44:55:66")

		w := &mockResponseWriter{}
		req := &radius.Request{
			Packet:     reqPacket,
			RemoteAddr: remoteAddr,
		}

		authHandler(w, req)

		if w.response == nil || w.response.Code != radius.CodeAccessAccept {
			t.Fatalf("Expected Access-Accept for device 2 after device 1 stopped, got %v", w.response)
		}
	})
}
