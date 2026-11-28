package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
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

	// Initialize storage (In-memory for fast demo, expandable to Redis / Postgres)
	store := storage.NewMemoryStore()

	// Initialize NAS Manager (Multi-NAS Whitelist & Per-Router Secret)
	nasMgr := nas.NewManager(cfg.Secret, cfg.AllowAnyNAS)
	if cfg.AllowedNAS != "" {
		nasMgr.LoadFromConfigString(cfg.AllowedNAS)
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

	// 1. Health check
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"uptime": time.Now().Format(time.RFC3339),
		})
	})

	// 2. Active online sessions list
	mux.HandleFunc("/sessions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		sessions := store.GetActiveSessions()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"total_online": len(sessions),
			"sessions":     sessions,
		})
	})

	// 3. Kick User / PoD (Packet of Disconnect - RFC 3576 / RFC 5176)
	mux.HandleFunc("/kick", func(w http.ResponseWriter, r *http.Request) {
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

		_ = json.NewEncoder(w).Encode(map[string]any{
			"success":    true,
			"message":    "User session terminated successfully on MikroTik",
			"username":   session.Username,
			"session_id": session.SessionID,
			"nas_ip":     nasIP,
		})
	})

	// 4. NAS Whitelist Management API (/nas)
	mux.HandleFunc("/nas", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total": nasMgr.ListClients(),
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
				"client":  client,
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
	})

	httpServer := &http.Server{
		Addr:    fmt.Sprintf(":%d", cfg.HTTPPort),
		Handler: mux,
	}

	go func() {
		slog.Info("HTTP Management API ready", "addr", fmt.Sprintf("http://localhost:%d", cfg.HTTPPort))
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
		"secret", string(cfg.Secret),
		"http_port", cfg.HTTPPort,
		"allow_any_nas", cfg.AllowAnyNAS,
	)
}
