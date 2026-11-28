package nas_test

import (
	"context"
	"testing"

	"radius-core/internal/nas"
)

type dummyAddr struct {
	addr string
}

func (d dummyAddr) Network() string { return "udp" }
func (d dummyAddr) String() string  { return d.addr }

func TestNASManager_Whitelist(t *testing.T) {
	defaultSecret := []byte("default123")
	mgr := nas.NewManager(defaultSecret, false) // strict mode (whitelist only)

	mgr.AddClient(&nas.Client{
		Name:    "Router-Pusat",
		IP:      "10.80.80.1",
		Secret:  "secret-core",
		CoAPort: 3799,
	})

	ctx := context.Background()

	// 1. Authorized NAS with custom secret
	sec, err := mgr.RADIUSSecret(ctx, dummyAddr{addr: "10.80.80.1:45678"})
	if err != nil {
		t.Fatalf("expected 10.80.80.1 to be authorized, got error: %v", err)
	}
	if string(sec) != "secret-core" {
		t.Fatalf("expected 'secret-core', got '%s'", string(sec))
	}

	// 2. Unauthorized NAS should return error and nil secret (packet will be dropped)
	_, err = mgr.RADIUSSecret(ctx, dummyAddr{addr: "192.168.1.100:12345"})
	if err == nil {
		t.Fatal("expected unauthorized IP to return error, got nil")
	}

	// 3. Test LoadFromConfigString
	mgr.LoadFromConfigString("172.16.0.1:sec172:3799, 127.0.0.1")
	sec172, err := mgr.RADIUSSecret(ctx, dummyAddr{addr: "172.16.0.1:5555"})
	if err != nil || string(sec172) != "sec172" {
		t.Fatalf("expected 'sec172', got '%s' (err: %v)", string(sec172), err)
	}

	secLocal, err := mgr.RADIUSSecret(ctx, dummyAddr{addr: "127.0.0.1:6666"})
	if err != nil || string(secLocal) != "default123" {
		t.Fatalf("expected fallback 'default123', got '%s' (err: %v)", string(secLocal), err)
	}
}

func TestNASManager_AllowAny(t *testing.T) {
	defaultSecret := []byte("global_secret")
	mgr := nas.NewManager(defaultSecret, true) // dev mode (allows any NAS IP)

	ctx := context.Background()
	sec, err := mgr.RADIUSSecret(ctx, dummyAddr{addr: "192.168.99.99:9999"})
	if err != nil {
		t.Fatalf("expected allowAny to permit IP, got err: %v", err)
	}
	if string(sec) != "global_secret" {
		t.Fatalf("expected 'global_secret', got '%s'", string(sec))
	}
}
