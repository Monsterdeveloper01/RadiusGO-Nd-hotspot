package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"radius-core/internal/config"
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

	// Start Lightweight HTTP Management & Health Server (Port 8085)
	startHTTPServer(ctx, cfg, store)

	// Start RADIUS Core Engine (Ports 1812 Auth & 1813 Acct)
	server := radius.NewServer(cfg, store)
	if err := server.Start(ctx); err != nil {
		slog.Error("RADIUS server stopped with error", "err", err)
		os.Exit(1)
	}

	slog.Info("RADIUS Core Engine stopped cleanly. Goodbye!")
}

func startHTTPServer(ctx context.Context, cfg *config.Config, store storage.Store) {
	mux := http.NewServeMux()

	// Health check
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"uptime": time.Now().Format(time.RFC3339),
		})
	})

	// Active online sessions list
	mux.HandleFunc("/sessions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		sessions := store.GetActiveSessions()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"total_online": len(sessions),
			"sessions":     sessions,
		})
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
	)
}
