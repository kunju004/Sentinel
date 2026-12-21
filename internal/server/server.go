// Package server wires config into running listeners: the data-plane proxy
// and a separate admin listener, with health checking and graceful shutdown.
package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/kunju004/Sentinel/internal/config"
	"github.com/kunju004/Sentinel/internal/proxy"
	"github.com/kunju004/Sentinel/internal/tlsutil"
	"github.com/kunju004/Sentinel/internal/upstream"
)

const shutdownGrace = 10 * time.Second

// Run starts everything and blocks until ctx is cancelled (graceful shutdown,
// returns nil) or a listener fails (returns the error).
func Run(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	pools, err := upstream.BuildPools(cfg)
	if err != nil {
		return err
	}

	healthCtx, stopHealth := context.WithCancel(ctx)
	defer stopHealth()
	for _, p := range pools {
		p.StartHealth(healthCtx, func(t *upstream.Target, healthy bool) {
			log.Warn("upstream health changed", "upstream", p.Name, "target", t.Host(), "healthy", healthy)
		})
	}

	data := &http.Server{
		Addr:              cfg.Listen,
		Handler:           proxy.New(cfg, pools, log),
		ReadHeaderTimeout: cfg.Limits.ReadHeaderTimeout,
		IdleTimeout:       cfg.Limits.IdleTimeout,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelError),
	}
	if cfg.TLS != nil {
		if data.TLSConfig, err = tlsutil.Server(cfg.TLS); err != nil {
			return err
		}
	}
	admin := &http.Server{
		Addr:              cfg.AdminListen,
		Handler:           adminMux(pools),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errc := make(chan error, 2)
	go func() {
		log.Info("data plane listening", "addr", cfg.Listen, "tls", cfg.TLS != nil)
		if cfg.TLS != nil {
			errc <- data.ListenAndServeTLS("", "") // certs already in TLSConfig
		} else {
			errc <- data.ListenAndServe()
		}
	}()
	go func() {
		log.Info("admin listening", "addr", cfg.AdminListen)
		errc <- admin.ListenAndServe()
	}()

	var runErr error
	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case runErr = <-errc:
	}

	// Graceful: stop accepting, let in-flight requests finish (bounded).
	sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	data.Shutdown(sctx)
	admin.Shutdown(sctx)
	if errors.Is(runErr, http.ErrServerClosed) {
		return nil
	}
	return runErr
}

// adminMux serves liveness and readiness. /healthz says "the process is up";
// /readyz says "every pool has at least one healthy target", which is what an
// orchestrator should gate traffic on.
func adminMux(pools map[string]*upstream.Pool) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		for name, p := range pools {
			if !p.AnyHealthy() {
				http.Error(w, "upstream "+name+" has no healthy targets", http.StatusServiceUnavailable)
				return
			}
		}
		w.Write([]byte("ready\n"))
	})
	return mux
}
