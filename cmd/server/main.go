package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"radius-core/internal/config"
	"radius-core/internal/nas"
	"radius-core/internal/radius"
	"radius-core/internal/storage"
)

func main() {
	cfg := config.Load()

	// Initialize structured logger
	var level slog.Level
	switch cfg.LogLevel {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(logger)

	printBanner(cfg)

	// Context for graceful shutdown
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Initialize storage (MySQL backed with automatic fallback to MemoryStore)
	var store storage.Store
	if cfg.StorageDriver == "mysql" && cfg.MySQLDSN() != "" {
		mysqlStore, err := storage.NewMySQLStore(cfg.MySQLDSN())
		if err != nil {
			slog.Warn("Failed to connect to MySQL database, falling back to MemoryStore", "err", err)
			store = storage.NewMemoryStore()
		} else {
			defer mysqlStore.Close()
			store = mysqlStore
			slog.Info("Storage engine: MySQL database active", "db", cfg.DBDatabase)
		}
	} else {
		store = storage.NewMemoryStore()
		slog.Info("Storage engine: In-Memory Store active")
	}

	// Initialize NAS Manager (Multi-NAS Whitelist & Per-Router Secret)
	nasMgr := nas.NewManager(cfg.Secret, cfg.AllowAnyNAS)
	if cfg.AllowedNAS != "" {
		nasMgr.LoadFromConfigString(cfg.AllowedNAS)
	}
	if mysqlStore, ok := store.(*storage.MySQLStore); ok {
		if dbClients, err := mysqlStore.LoadNASClients(); err == nil {
			for _, c := range dbClients {
				nasMgr.AddClient(&nas.Client{
					Name:    c.Name,
					IP:      c.IP,
					Secret:  c.Secret,
					CoAPort: 3799,
				})
			}
			if len(dbClients) > 0 {
				slog.Info("Loaded NAS clients from MySQL radius_clients", "count", len(dbClients))
			}
		} else {
			slog.Warn("Could not load radius_clients from MySQL", "err", err)
		}
	}

	// Start Lightweight HTTP Management & Health Server (Port 8085)
	startHTTPServer(ctx, cfg, store, nasMgr)

	// Start RADIUS Core Engine (Ports 1812 Auth & 1813 Acct)
	server := radius.NewServer(cfg, store, nasMgr)
	if err := server.Start(ctx); err != nil {
		slog.Error("RADIUS server stopped with error", "err", err)
		os.Exit(1)
	}

	slog.Info("RADIUS Core Engine stopped cleanly. Goodbye!")
}

type KickRequest struct {
	Username  string `json:"username"`
	SessionID string `json:"session_id"`
	NASIP     string `json:"nas_ip"`
}

func startHTTPServer(ctx context.Context, cfg *config.Config, store storage.Store, nasMgr *nas.Manager) {
	mux := http.NewServeMux()

	// requireAuth protects internal management endpoints with a Bearer token or X-API-Key header
	requireAuth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if cfg.APIToken != "" {
				authHeader := r.Header.Get("Authorization")
				apiKey := r.Header.Get("X-API-Key")

				provided := ""
				if strings.HasPrefix(authHeader, "Bearer ") {
					provided = strings.TrimPrefix(authHeader, "Bearer ")
				} else if apiKey != "" {
					provided = apiKey
				}

				if subtle.ConstantTimeCompare([]byte(provided), []byte(cfg.APIToken)) != 1 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"error": "unauthorized: missing or invalid API token",
					})
					return
				}
			}
			next(w, r)
		}
	}

	// 1. Health check (Public ping for uptime monitors)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":          "ok",
			"engine":          "GoRADIUS",
			"uptime":          time.Now().Format(time.RFC3339),
			"auth_port":       cfg.AuthPort,
			"acct_port":       cfg.AcctPort,
			"voucher_pattern": cfg.VoucherPattern,
			"storage_driver":  cfg.StorageDriver,
			"total_online":    len(store.GetActiveSessions()),
		})
	})

	// 1b. Live AAA Telemetry & Fraud Logs (Protected)
	mux.HandleFunc("/logs", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		logs := store.GetRecentEvents(50)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"logs": logs,
		})
	}))

	// 2. Active online sessions list (Protected)
	mux.HandleFunc("/sessions", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		sessions := store.GetActiveSessions()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"total_online": len(sessions),
			"sessions":     sessions,
		})
	}))

	// 3. Kick User / PoD (Packet of Disconnect - RFC 3576 / RFC 5176) (Protected)
	mux.HandleFunc("/kick", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "method not allowed, use POST"})
			return
		}

		var req KickRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid JSON request body"})
			return
		}

		if req.Username == "" && req.SessionID == "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "either username or session_id is required"})
			return
		}

		// Locate active session in storage
		var session *storage.Session
		var err error
		if req.SessionID != "" {
			session, err = store.GetActiveSessionByID(req.SessionID)
		} else {
			session, err = store.GetActiveSessionByUsername(req.Username)
		}

		if err != nil || session == nil {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"error":   "active online session not found for specified user",
			})
			return
		}

		// Determine target NAS IP and Secret
		nasIP := session.NASIP
		if req.NASIP != "" {
			nasIP = req.NASIP
		}

		nasClient, ok := nasMgr.GetClient(nasIP)
		coaPort := 3799
		if ok && nasClient.CoAPort > 0 {
			coaPort = nasClient.CoAPort
		}
		secret := nasMgr.GetSecretForNAS(nasIP)

		// Send UDP Disconnect-Request (PoD) to MikroTik
		disconnectOpts := radius.DisconnectOptions{
			NASIP:     nasIP,
			CoAPort:   coaPort,
			Secret:    secret,
			Username:  session.Username,
			SessionID: session.SessionID,
			FramedIP:  session.ClientIP,
		}

		if err := radius.SendDisconnectRequest(r.Context(), disconnectOpts); err != nil {
			slog.Warn("Disconnect-Request failed", "err", err, "nas", nasIP, "user", session.Username)
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"error":   err.Error(),
			})
			return
		}

		// Mark session terminated in storage
		_ = store.StopSession(session.SessionID, session.BytesIn, session.BytesOut, session.SessionTime)
		store.RecordEvent("Disconnect", "Success", session.Username, nasIP, fmt.Sprintf("User kicked via Admin Panel (Session: %s)", session.SessionID))

		_ = json.NewEncoder(w).Encode(map[string]any{
			"success":    true,
			"message":    "User session terminated successfully on MikroTik",
			"username":   session.Username,
			"session_id": session.SessionID,
			"nas_ip":     nasIP,
		})
	}))

	// 4. NAS Whitelist Management API (/nas) (Protected)
	mux.HandleFunc("/nas", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			// Mask shared secret from output to prevent credentials leakage
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clients": nasMgr.ListSafeClients(),
			})
		case http.MethodPost:
			var client nas.Client
			if err := json.NewDecoder(r.Body).Decode(&client); err != nil || client.IP == "" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid NAS client payload, IP required"})
				return
			}
			nasMgr.AddClient(&client)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "NAS client registered successfully",
				"client":  client.ToResponse(),
			})
		case http.MethodDelete:
			ip := strings.TrimSpace(r.URL.Query().Get("ip"))
			if ip == "" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "query parameter ?ip=... is required"})
				return
			}
			nasMgr.RemoveClient(ip)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"message": "NAS client removed successfully",
				"ip":      ip,
			})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "method not allowed"})
		}
	}))

	// 5. NAS Ping / Connectivity Probe API (/nas/ping) (Protected)
	mux.HandleFunc("/nas/ping", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "method not allowed, use POST"})
			return
		}

		var req struct {
			IP      string `json:"ip"`
			Name    string `json:"name"`
			CoAPort int    `json:"coa_port"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		targetIP := strings.TrimSpace(req.IP)
		targetName := strings.TrimSpace(req.Name)
		coaPort := req.CoAPort
		if coaPort <= 0 {
			coaPort = 3799
		}

		if targetIP == "" {
			// If no specific IP provided, pick the first registered NAS client
			safeList := nasMgr.ListSafeClients()
			if len(safeList) > 0 {
				targetIP = safeList[0].IP
				if targetName == "" {
					targetName = safeList[0].Name
				}
				if safeList[0].CoAPort > 0 {
					coaPort = safeList[0].CoAPort
				}
			}
		}

		if targetIP == "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"error":   "IP address required, or register a NAS client first",
			})
			return
		}

		if targetName == "" {
			targetName = targetIP
		}

		alive, latency, probeType := pingRouter(r.Context(), targetIP, coaPort)
		if alive {
			msg := fmt.Sprintf("Koneksi ke MikroTik '%s' (%s) terhubung! Latensi: %v (%s)", targetName, targetIP, latency, probeType)
			store.RecordEvent("NAS-Probe", "Success", "Router Check", targetIP, msg)
			slog.Info("NAS Probe Succeeded", "ip", targetIP, "latency", latency, "probe", probeType)

			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":    true,
				"ip":         targetIP,
				"name":       targetName,
				"latency":    latency.String(),
				"latency_ms": latency.Milliseconds(),
				"probe_type": probeType,
				"message":    msg,
			})
			return
		}

		failMsg := fmt.Sprintf("MikroTik '%s' (%s) tidak merespons (Unreachable / Timeout)", targetName, targetIP)
		store.RecordEvent("NAS-Probe", "Failed", "Router Check", targetIP, failMsg)
		slog.Warn("NAS Probe Failed", "ip", targetIP)

		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": false,
			"ip":      targetIP,
			"name":    targetName,
			"error":   failMsg,
		})
	}))

	// Housekeeping worker: Purge stopped sessions older than 24 hours to prevent RAM exhaustion
	go func() {
		ticker := time.NewTicker(30 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				purged := store.CleanupStoppedSessions(24 * time.Hour)
				if purged > 0 {
					slog.Info("Housekeeping: Purged expired sessions from memory", "count", purged)
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	httpAddr := fmt.Sprintf("%s:%d", cfg.HTTPHost, cfg.HTTPPort)
	httpServer := &http.Server{
		Addr:    httpAddr,
		Handler: mux,
	}

	go func() {
		slog.Info("HTTP Management API ready", "addr", fmt.Sprintf("http://%s", httpAddr))
		if cfg.APIToken == "" {
			slog.Warn("SECURITY WARNING: HTTP_API_TOKEN is not set in .env. Management API is currently unprotected!")
		}
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Warn("HTTP server error", "err", err)
		}
	}()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()
}

func printBanner(cfg *config.Config) {
	fmt.Println(`
  ██████╗  █████╗ ██████╗ ██╗██╗   ██╗███████╗    ██████╗  ██████╗ 
  ██╔══██╗██╔══██╗██╔══██╗██║██║   ██║██╔════╝   ██╔════╝ ██╔═══██╗
  ██████╔╝███████║██║  ██║██║██║   ██║███████╗   ██║  ███╗██║   ██║
  ██╔══██╗██╔══██║██║  ██║██║██║   ██║╚════██║   ██║   ██║██║   ██║
  ██║  ██║██║  ██║██████╔╝██║╚██████╔╝███████║██╗╚██████╔╝╚██████╔╝
  ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚═╝ ╚═════╝ ╚══════╝╚═╝ ╚═════╝  ╚═════╝ 
                 HIGH PERFORMANCE AAA ENGINE
	`)
	slog.Info("Configuration loaded",
		"auth_port", cfg.AuthPort,
		"acct_port", cfg.AcctPort,
		"http_addr", fmt.Sprintf("%s:%d", cfg.HTTPHost, cfg.HTTPPort),
		"allow_any_nas", cfg.AllowAnyNAS,
		"auth_token_set", cfg.APIToken != "",
		"voucher_pattern", cfg.VoucherPattern,
	)

	if string(cfg.Secret) == "testing123" {
		slog.Warn("SECURITY WARNING: Using default RADIUS_SECRET ('testing123'). Change this in .env for production!")
	}
	if cfg.AllowAnyNAS {
		slog.Warn("SECURITY NOTICE: RADIUS_ALLOW_ANY_NAS is enabled. Set to false in production to enforce router IP whitelist.")
	}
}

// pingRouter probes a MikroTik router using ICMP echo or management TCP ports
func pingRouter(ctx context.Context, ip string, coaPort int) (bool, time.Duration, string) {
	start := time.Now()

	// 1. Try ICMP Ping
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "ping", "-n", "1", "-w", "1500", ip)
	} else {
		cmd = exec.CommandContext(ctx, "ping", "-c", "1", "-W", "2", ip)
	}

	if err := cmd.Run(); err == nil {
		duration := time.Since(start).Round(time.Millisecond)
		return true, duration, "ICMP Echo Reply"
	}

	// 2. Fallback: Probe common MikroTik management ports (8291 Winbox, 8728 API, 80 Web, 443 SSL, 22 SSH)
	ports := []int{8291, 8728, 80, 443, 22}
	if coaPort > 0 && coaPort != 3799 {
		ports = append([]int{coaPort}, ports...)
	}

	dialer := net.Dialer{Timeout: 1 * time.Second}
	for _, port := range ports {
		conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", ip, port))
		if err == nil {
			_ = conn.Close()
			duration := time.Since(start).Round(time.Millisecond)
			return true, duration, fmt.Sprintf("TCP Port %d Reachable", port)
		}
	}

	return false, 0, "Unreachable"
}
