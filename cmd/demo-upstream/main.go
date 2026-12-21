// Command demo-upstream is a tiny HTTP backend used by the Compose stack and
// by manual experiments. It is NOT part of the gateway: it exists so there is
// something to proxy to, with knobs to provoke failures.
//
// Environment:
//
//	NAME            identifies this instance in responses (default "upstream")
//	LISTEN          address to serve on (default ":8080")
//	CERT_FILE, KEY_FILE   serve HTTPS with this keypair
//	CLIENT_CA_FILE        additionally REQUIRE and verify client certificates (mTLS)
//	HEALTH_LISTEN         optional plain-HTTP listener serving only /healthz,
//	                      so container health checks work even when LISTEN is mTLS
//
// Endpoints: /healthz, /slow?ms=N (sleep), /status?code=N, anything else
// echoes request metadata as JSON.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

func main() {
	probe := flag.String("healthcheck", "", "GET this URL and exit 0 if it returns 2xx (for container HEALTHCHECK)")
	flag.Parse()
	if *probe != "" {
		os.Exit(healthcheck(*probe))
	}

	name := env("NAME", "upstream")
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("upstream", name)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		ms, _ := strconv.Atoi(r.URL.Query().Get("ms"))
		ms = min(max(ms, 0), 10_000)
		select {
		case <-time.After(time.Duration(ms) * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		describe(name, w, r)
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		code, err := strconv.Atoi(r.URL.Query().Get("code"))
		if err != nil || code < 200 || code > 599 {
			code = http.StatusBadRequest
		}
		w.WriteHeader(code)
		fmt.Fprintf(w, "status %d from %s\n", code, name)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { describe(name, w, r) })

	srv := &http.Server{Addr: env("LISTEN", ":8080"), Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	servers := []*http.Server{srv}
	errc := make(chan error, 2)

	secure := os.Getenv("CERT_FILE") != ""
	if secure {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if caFile := os.Getenv("CLIENT_CA_FILE"); caFile != "" {
			pem, err := os.ReadFile(caFile)
			if err != nil {
				fatal(log, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				fatal(log, errors.New("CLIENT_CA_FILE has no certificates"))
			}
			cfg.ClientCAs, cfg.ClientAuth = pool, tls.RequireAndVerifyClientCert
		}
		srv.TLSConfig = cfg
	}
	go func() {
		log.Info("listening", "addr", srv.Addr, "tls", secure, "mtls", srv.TLSConfig != nil && srv.TLSConfig.ClientAuth == tls.RequireAndVerifyClientCert)
		if secure {
			errc <- srv.ListenAndServeTLS(os.Getenv("CERT_FILE"), os.Getenv("KEY_FILE"))
		} else {
			errc <- srv.ListenAndServe()
		}
	}()

	if hl := os.Getenv("HEALTH_LISTEN"); hl != "" {
		hm := http.NewServeMux()
		hm.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
		hs := &http.Server{Addr: hl, Handler: hm, ReadHeaderTimeout: 5 * time.Second}
		servers = append(servers, hs)
		go func() { errc <- hs.ListenAndServe() }()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			fatal(log, err)
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		s.Shutdown(sctx)
	}
}

func describe(name string, w http.ResponseWriter, r *http.Request) {
	out := map[string]any{
		"upstream":   name,
		"method":     r.Method,
		"path":       r.URL.Path,
		"host":       r.Host,
		"request_id": r.Header.Get("X-Request-ID"),
		"client_ip":  r.Header.Get("X-Forwarded-For"),
		"proto":      r.Header.Get("X-Forwarded-Proto"),
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		out["client_cert_cn"] = r.TLS.PeerCertificates[0].Subject.CommonName
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func healthcheck(url string) int {
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return 1
	}
	return 0
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func fatal(log *slog.Logger, err error) {
	log.Error("fatal", "error", err)
	os.Exit(1)
}
