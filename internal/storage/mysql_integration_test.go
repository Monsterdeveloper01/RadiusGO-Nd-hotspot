package storage

import (
	"database/sql"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

func TestMySQLStore_EndToEndIntegration(t *testing.T) {
	dsn := "root:@tcp(127.0.0.1:3306)/nd-hotspot-v2?parseTime=true"
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Skipf("Skipping integration test: cannot open db: %v", err)
		return
	}
	defer db.Close()

	if err := db.Ping(); err != nil {
		t.Skipf("Skipping integration test: MySQL not running on 127.0.0.1:3306: %v", err)
		return
	}

	// 1. Clean up any leftover test data
	testCode := "n8d492"
	testRegularCode := "n9d888"
	cleanup := func() {
		_, _ = db.Exec("DELETE FROM vouchers WHERE code IN (?, ?)", testCode, testRegularCode)
		_, _ = db.Exec("DELETE FROM voucher_plans WHERE name LIKE 'TEST_GORADIUS_%'")
	}
	cleanup()
	defer cleanup()

	// 2. Insert test GoRADIUS plan
	resPlan, err := db.Exec(`
		INSERT INTO voucher_plans (
			name, price, duration, speed_limit, shared_users, use_goradius, created_at, updated_at
		) VALUES (
			'TEST_GORADIUS_2H', 5000, '2h', '10M/10M', 1, 1, NOW(), NOW()
		)
	`)
	if err != nil {
		t.Fatalf("Failed to insert test GoRADIUS plan: %v", err)
	}
	planID, err := resPlan.LastInsertId()
	if err != nil {
		t.Fatalf("Failed to get planID: %v", err)
	}

	// 3. Insert test Regular plan (use_goradius = 0)
	resRegPlan, err := db.Exec(`
		INSERT INTO voucher_plans (
			name, price, duration, speed_limit, shared_users, use_goradius, created_at, updated_at
		) VALUES (
			'TEST_GORADIUS_REGULAR', 3000, '1h', '5M/5M', 1, 0, NOW(), NOW()
		)
	`)
	if err != nil {
		t.Fatalf("Failed to insert test regular plan: %v", err)
	}
	regPlanID, _ := resRegPlan.LastInsertId()

	// 4. Insert test vouchers
	_, err = db.Exec(`
		INSERT INTO vouchers (
			voucher_plan_id, code, status, created_at, updated_at
		) VALUES (?, ?, 'sold', NOW(), NOW())
	`, planID, testCode)
	if err != nil {
		t.Fatalf("Failed to insert test GoRADIUS voucher: %v", err)
	}

	_, err = db.Exec(`
		INSERT INTO vouchers (
			voucher_plan_id, code, status, created_at, updated_at
		) VALUES (?, ?, 'sold', NOW(), NOW())
	`, regPlanID, testRegularCode)
	if err != nil {
		t.Fatalf("Failed to insert test regular voucher: %v", err)
	}

	// 5. Instantiate MySQLStore
	store, err := NewMySQLStore(dsn)
	if err != nil {
		t.Fatalf("Failed to create MySQLStore: %v", err)
	}
	defer store.Close()

	// -------------------------------------------------------------
	// TEST CASE 1: GetUser for GoRADIUS voucher
	// -------------------------------------------------------------
	t.Run("GetUser_GoRadiusVoucher_Success", func(t *testing.T) {
		u, err := store.GetUser(testCode)
		if err != nil {
			t.Fatalf("Expected voucher %s to be found, got error: %v", testCode, err)
		}
		if u.Username != testCode {
			t.Errorf("Expected username %s, got %s", testCode, u.Username)
		}
		if u.Password != testCode {
			t.Errorf("Expected password to match username %s, got %s", testCode, u.Password)
		}
		if u.RateLimit != "10M/10M" {
			t.Errorf("Expected RateLimit 10M/10M, got %s", u.RateLimit)
		}
		if u.SessionTimeout != 7200 { // 2 hours = 7200 seconds
			t.Errorf("Expected SessionTimeout 7200s, got %d", u.SessionTimeout)
		}
		if u.SharedUsers != 1 {
			t.Errorf("Expected SharedUsers 1, got %d", u.SharedUsers)
		}
	})

	// -------------------------------------------------------------
	// TEST CASE 2: Negative test - Regular voucher (use_goradius = 0) must be rejected
	// -------------------------------------------------------------
	t.Run("GetUser_RegularVoucher_Ignored", func(t *testing.T) {
		_, err := store.GetUser(testRegularCode)
		if err != ErrUserNotFound {
			t.Fatalf("Expected ErrUserNotFound for regular voucher (use_goradius=0), got: %v", err)
		}
	})

	// -------------------------------------------------------------
	// TEST CASE 3: Accounting Start & DB State Transition
	// -------------------------------------------------------------
	clientMAC1 := "AA:BB:CC:11:22:33"
	sessID1 := "sess-goradius-001"

	t.Run("StartSession_UpdatesDatabase", func(t *testing.T) {
		sess := &Session{
			SessionID: sessID1,
			Username:  testCode,
			ClientIP:  "192.168.88.250",
			ClientMAC: clientMAC1,
			StartTime: time.Now(),
		}

		if err := store.StartSession(sess); err != nil {
			t.Fatalf("Failed to start session: %v", err)
		}

		// Verify database row directly
		var status, mac string
		var usedAt, expiresAt NullTime
		err = db.QueryRow(`
			SELECT status, COALESCE(mac_address, ''), used_at, expires_at 
			FROM vouchers WHERE code = ?
		`, testCode).Scan(&status, &mac, &usedAt, &expiresAt)
		if err != nil {
			t.Fatalf("Failed to query voucher from DB: %v", err)
		}

		if status != "used" {
			t.Errorf("Expected status 'used', got '%s'", status)
		}
		if !usedAt.Valid {
			t.Errorf("Expected used_at to be set, but was null")
		}
		if !expiresAt.Valid {
			t.Errorf("Expected expires_at to be calculated, but was null")
		}
		if mac != clientMAC1 {
			t.Errorf("Expected mac_address %s, got %s", clientMAC1, mac)
		}
	})

	// -------------------------------------------------------------
	// TEST CASE 4: Reconnection from SAME device is permitted
	// -------------------------------------------------------------
	t.Run("Reconnect_SameDevice_Allowed", func(t *testing.T) {
		count, isSameDevice := store.CountActiveSessionsForUser(testCode, clientMAC1)
		if count != 1 {
			t.Errorf("Expected active count 1, got %d", count)
		}
		if !isSameDevice {
			t.Errorf("Expected isSameDevice=true for same MAC %s", clientMAC1)
		}
	})

	// -------------------------------------------------------------
	// TEST CASE 5: Second device multi-login is BLOCKED
	// -------------------------------------------------------------
	t.Run("MultiLogin_SecondDevice_Blocked", func(t *testing.T) {
		clientMAC2 := "DD:EE:FF:44:55:66"
		count, isSameDevice := store.CountActiveSessionsForUser(testCode, clientMAC2)
		if count != 1 {
			t.Errorf("Expected active count 1, got %d", count)
		}
		if isSameDevice {
			t.Errorf("Expected isSameDevice=false for different MAC %s", clientMAC2)
		}

		// Check logic in auth.go:
		// activeCount >= maxUsers && !isSameDeviceActive -> Access-Reject
		maxUsers := 1
		isBlocked := (count >= maxUsers && !isSameDevice)
		if !isBlocked {
			t.Errorf("Expected multi-login attempt to be blocked!")
		}
	})

	// -------------------------------------------------------------
	// TEST CASE 6: Accounting Stop cleans up active session
	// -------------------------------------------------------------
	t.Run("StopSession_CleansUp", func(t *testing.T) {
		if err := store.StopSession(sessID1, 1024, 2048, 120); err != nil {
			t.Fatalf("Failed to stop session: %v", err)
		}

		count, _ := store.CountActiveSessionsForUser(testCode, clientMAC1)
		if count != 0 {
			t.Errorf("Expected active count 0 after StopSession, got %d", count)
		}
	})
}
