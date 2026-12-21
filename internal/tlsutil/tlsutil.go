// Package tlsutil builds crypto/tls configs for the two TLS roles Sentinel
// plays: terminating client TLS (server role) and dialing upstreams with
// optional mutual TLS (client role).
package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"github.com/kunju004/Sentinel/internal/config"
)

// Server returns the TLS config for the data-plane listener. The certificate
// is loaded once at startup; rotating it requires a restart (see README).
func Server(c *config.TLS) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load server keypair: %w", err)
	}
	min := uint16(tls.VersionTLS12)
	if c.MinVersion == "1.3" {
		min = tls.VersionTLS13
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: min}, nil
}

// Upstream returns the client-side TLS config for dialing an upstream. A nil
// input yields nil, which makes http.Transport use system roots and no client
// certificate. Verification is never disabled: there is deliberately no
// insecure_skip_verify option.
func Upstream(c *config.UpstreamTLS) (*tls.Config, error) {
	if c == nil {
		return nil, nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: c.ServerName}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read upstream ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("upstream ca_file contains no valid PEM certificates")
		}
		cfg.RootCAs = pool
	}
	if c.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load upstream client keypair: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}
