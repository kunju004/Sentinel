package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kunju004/Sentinel/internal/config"
)

type pair struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
	kpem []byte
}

// issue creates a cert signed by parent (or self-signed CA if parent == nil).
func issue(t *testing.T, cn string, isCA bool, parent *pair, usage x509.ExtKeyUsage) *pair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		DNSNames:              []string{cn},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	if isCA {
		// A CA must not carry an EKU: it would constrain every cert beneath it.
		tpl.KeyUsage |= x509.KeyUsageCertSign
		tpl.ExtKeyUsage = nil
	}
	signer, signKey := tpl, key
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	kder, _ := x509.MarshalECPrivateKey(key)
	return &pair{
		cert: cert, key: key,
		pem:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		kpem: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}),
	}
}

func write(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestUpstreamMTLS runs a real mTLS handshake: the upstream requires a client
// certificate signed by our CA, and the client config comes from
// tlsutil.Upstream. It checks both the accept and the reject path.
func TestUpstreamMTLS(t *testing.T) {
	dir := t.TempDir()
	ca := issue(t, "test-ca", true, nil, x509.ExtKeyUsageServerAuth)
	srvCert := issue(t, "localhost", false, ca, x509.ExtKeyUsageServerAuth)
	cliCert := issue(t, "sentinel", false, ca, x509.ExtKeyUsageClientAuth)
	otherCA := issue(t, "rogue-ca", true, nil, x509.ExtKeyUsageServerAuth)
	rogueCli := issue(t, "rogue", false, otherCA, x509.ExtKeyUsageClientAuth)

	caFile := write(t, dir, "ca.pem", ca.pem)
	cliCrt := write(t, dir, "cli.pem", cliCert.pem)
	cliKey := write(t, dir, "cli.key", cliCert.kpem)
	rogueCrt := write(t, dir, "rogue.pem", rogueCli.pem)
	rogueKey := write(t, dir, "rogue.key", rogueCli.kpem)

	clientPool := x509.NewCertPool()
	clientPool.AddCert(ca.cert)
	tlsCert, err := tls.X509KeyPair(srvCert.pem, srvCert.kpem)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(r.TLS.PeerCertificates[0].Subject.CommonName))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientPool}
	srv.StartTLS()
	defer srv.Close()

	tests := []struct {
		name    string
		cfg     *config.UpstreamTLS
		wantErr bool
	}{
		{"valid client cert accepted", &config.UpstreamTLS{CAFile: caFile, CertFile: cliCrt, KeyFile: cliKey}, false},
		{"no client cert rejected", &config.UpstreamTLS{CAFile: caFile}, true},
		{"client cert from untrusted CA rejected", &config.UpstreamTLS{CAFile: caFile, CertFile: rogueCrt, KeyFile: rogueKey}, true},
		{"server not trusted (no CA) rejected", &config.UpstreamTLS{CertFile: cliCrt, KeyFile: cliKey}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tcfg, err := Upstream(tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			c := &http.Client{Transport: &http.Transport{TLSClientConfig: tcfg}, Timeout: 3 * time.Second}
			resp, err := c.Get(srv.URL)
			if tc.wantErr {
				if err == nil {
					resp.Body.Close()
					t.Fatal("expected handshake failure, got success")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("status %d", resp.StatusCode)
			}
		})
	}
}

func TestUpstream_Errors(t *testing.T) {
	dir := t.TempDir()
	junk := write(t, dir, "junk.pem", []byte("not pem"))
	tests := []struct {
		name string
		cfg  *config.UpstreamTLS
	}{
		{"missing CA file", &config.UpstreamTLS{CAFile: filepath.Join(dir, "nope")}},
		{"CA without certs", &config.UpstreamTLS{CAFile: junk}},
		{"bad keypair", &config.UpstreamTLS{CertFile: junk, KeyFile: junk}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Upstream(tc.cfg); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	if c, err := Upstream(nil); c != nil || err != nil {
		t.Fatalf("nil config should yield nil,nil; got %v,%v", c, err)
	}
}

func TestServer_MinVersion(t *testing.T) {
	dir := t.TempDir()
	ca := issue(t, "localhost", true, nil, x509.ExtKeyUsageServerAuth)
	crt, key := write(t, dir, "c.pem", ca.pem), write(t, dir, "k.pem", ca.kpem)
	for ver, want := range map[string]uint16{"1.2": tls.VersionTLS12, "1.3": tls.VersionTLS13} {
		cfg, err := Server(&config.TLS{CertFile: crt, KeyFile: key, MinVersion: ver})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.MinVersion != want {
			t.Errorf("min_version %s -> %x, want %x", ver, cfg.MinVersion, want)
		}
	}
	if _, err := Server(&config.TLS{CertFile: crt, KeyFile: filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("expected error for missing key")
	}
}
