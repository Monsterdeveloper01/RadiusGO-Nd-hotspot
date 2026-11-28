package radius

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"radius-core/internal/config"
	"radius-core/internal/nas"
	"radius-core/internal/storage"

	"layeh.com/radius"
)

type Server struct {
	cfg        *config.Config
	store      storage.Store
	nasMgr     *nas.Manager
	authServer *radius.PacketServer
	acctServer *radius.PacketServer
}

func NewServer(cfg *config.Config, store storage.Store, nasMgr *nas.Manager) *Server {
	authServer := &radius.PacketServer{
		Addr:         fmt.Sprintf(":%d", cfg.AuthPort),
		Network:      "udp",
		SecretSource: nasMgr,
		Handler:      HandleAuth(store, nasMgr, cfg.VoucherPattern),
	}

	acctServer := &radius.PacketServer{
		Addr:         fmt.Sprintf(":%d", cfg.AcctPort),
		Network:      "udp",
		SecretSource: nasMgr,
		Handler:      HandleAcct(store, cfg.VoucherPattern),
	}

	return &Server{
		cfg:        cfg,
		store:      store,	
		nasMgr:     nasMgr,
		authServer: authServer,
		acctServer: acctServer,
	}
}

func (s *Server) Start(ctx context.Context) error {
	var wg sync.WaitGroup
	errChan := make(chan error, 2)

	// 1. Run Auth Server (UDP 1812)
	wg.Add(1)
	go func() {
		defer wg.Done()
		slog.Info("Starting RADIUS Auth Listener", "port", s.cfg.AuthPort, "proto", "udp")
		if err := s.authServer.ListenAndServe(); err != nil && err != radius.ErrServerShutdown {
			errChan <- fmt.Errorf("auth server error: %w", err)
		}
	}()

	// 2. Run Acct Server (UDP 1813)
	wg.Add(1)
	go func() {
		defer wg.Done()
		slog.Info("Starting RADIUS Acct Listener", "port", s.cfg.AcctPort, "proto", "udp")
		if err := s.acctServer.ListenAndServe(); err != nil && err != radius.ErrServerShutdown {
			errChan <- fmt.Errorf("acct server error: %w", err)
		}
	}()

	// Wait for context cancellation (SIGINT/SIGTERM)
	go func() {
		<-ctx.Done()
		slog.Info("Shutting down RADIUS listeners gracefully...")
		_ = s.authServer.Shutdown(context.Background())
		_ = s.acctServer.Shutdown(context.Background())
	}()

	wg.Wait()
	close(errChan)

	if len(errChan) > 0 {
		return <-errChan
	}
	return nil
}
