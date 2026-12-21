package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/kunju004/Sentinel/internal/config"
	"github.com/kunju004/Sentinel/internal/metrics"
	"github.com/kunju004/Sentinel/internal/proxy"
	"github.com/kunju004/Sentinel/internal/server"
	"github.com/kunju004/Sentinel/internal/tlsutil"
	"github.com/kunju004/Sentinel/internal/upstream"
)

// body is what the upstream returns: ~300 bytes of JSON, a typical small API
// response. The upstream does no work, so any added latency is the gateway's.
var body = []byte(`{"items":[{"id":1,"name":"trail runner","price":89.5},{"id":2,"name":"road racer","price":120.0},` +
	`{"id":3,"name":"track spike","price":75.25}],"page":2,"total":3,"next":null,"cached":false,"source":"bench"}` + "\n")

// startServer serves h on a loopback port and returns its address.
func startServer(h http.Handler, tlsCfg *tls.Config) (addr string, stop func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, TLSConfig: tlsCfg}
	if tlsCfg != nil {
		go srv.ServeTLS(ln, "", "")
	} else {
		go srv.Serve(ln)
	}
	return ln.Addr().String(), func() { srv.Close() }, nil
}

func newUpstream() (url string, stop func(), err error) {
	addr, stop, err := startServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}), nil)
	return "http://" + addr, stop, err
}

// routeYAML snippets for the layers under test.
const (
	routePlain = `{name: api, upstream: u, match: {path_prefix: "/api/"}}`
	// The limit is set so high it never rejects: we are measuring the
	// limiter's per-request COST here, not its behaviour (see accuracy tests).
	routeFull = `{name: api, upstream: u, match: {path_prefix: "/api/"},
  rate_limit: {rate: 1000000000, burst: 1000000000},
  inspect: {sql_injection: true, path_traversal: true, mode: block}}`
)

func parseCfg(upURL, route string) (*config.Config, error) {
	return config.Parse([]byte(fmt.Sprintf("upstreams: [{name: u, targets: [{url: %q}]}]\nroutes: [%s]\n", upURL, route)))
}

var quietLog = slog.New(slog.NewJSONHandler(io.Discard, nil))

// layer selects how much of the gateway is under the request path.
type layer int

const (
	layerCore    layer = iota // proxy.Handler only: router + ReverseProxy + pool
	layerGateway              // + request ID, JSON access log, recover, Prometheus metrics
)

// buildGateway returns the gateway handler for a config at the chosen layer.
func buildGateway(ctx context.Context, cfg *config.Config, l layer) (http.Handler, error) {
	pools, err := upstream.BuildPools(cfg)
	if err != nil {
		return nil, err
	}
	if l == layerCore {
		return proxy.New(cfg, pools, quietLog, nil)
	}
	return server.BuildHandler(ctx, cfg, pools, quietLog, metrics.New(pools))
}

// ephemeralTLS creates a throwaway self-signed ECDSA cert for 127.0.0.1 in a
// temp dir and returns server TLS config + a client config that trusts it.
// (Generated at run time, never written anywhere that is committed.)
func ephemeralTLS() (srv *tls.Config, cli *tls.Config, cleanup func(), err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "bench"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	dir, err := os.MkdirTemp("", "sentinel-bench-tls")
	if err != nil {
		return nil, nil, nil, err
	}
	cert, key2 := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(key2, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600)

	// Use the gateway's own loader so the benchmark exercises the real TLS path.
	srv, err = tlsutil.Server(&config.TLS{CertFile: cert, KeyFile: key2, MinVersion: "1.2"})
	if err != nil {
		return nil, nil, nil, err
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return srv, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, func() { os.RemoveAll(dir) }, nil
}

// newClient builds an HTTP/1.1 keep-alive client sized for conc workers.
// HTTP/2 is deliberately not offered so every scenario speaks the same
// protocol to the gateway.
func newClient(conc int, tlsCfg *tls.Config) *http.Client {
	return &http.Client{Transport: &http.Transport{
		MaxIdleConns: conc * 2, MaxIdleConnsPerHost: conc * 2, IdleConnTimeout: 90 * time.Second,
		DisableCompression: true, TLSClientConfig: tlsCfg, ForceAttemptHTTP2: false,
	}}
}
