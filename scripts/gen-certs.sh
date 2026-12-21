#!/usr/bin/env bash
# Generates THROWAWAY TLS material for local demos and tests into ./certs.
#
#   ca.pem / ca.key              demo certificate authority
#   server.pem / server.key      gateway data-plane certificate (TLS termination)
#   client.pem / client.key      client cert the gateway presents to mTLS upstreams
#   upstream-c.pem / .key        server cert for the mTLS demo upstream
#
# Nothing here is committed (certs/ is gitignored) and nothing is secret:
# every developer / CI run generates its own CA. ECDSA P-256, short-lived.
#
# NOTE: private keys are made world-readable (0644) on purpose, because the
# containers run as a non-root uid that differs from your host uid and must be
# able to read the bind-mounted files. That is acceptable ONLY for throwaway
# demo keys. Never do this with real keys.
set -euo pipefail

OUT="${1:-certs}"
DAYS="${DAYS:-30}"

if [[ -f "$OUT/ca.pem" && "${FORCE:-0}" != "1" ]]; then
  echo "certs already exist in $OUT (set FORCE=1 to regenerate)"
  exit 0
fi

command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }
rm -rf "$OUT"
mkdir -p "$OUT"
cd "$OUT"

echo "==> CA"
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days "$DAYS" -subj "/CN=Sentinel Demo CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out ca.pem

# issue <basename> <CN> <subjectAltName> <extendedKeyUsage>
issue() {
  local name="$1" cn="$2" san="$3" eku="$4"
  echo "==> $name (CN=$cn)"
  openssl ecparam -name prime256v1 -genkey -noout -out "$name.key"
  openssl req -new -key "$name.key" -subj "/CN=$cn" -out "$name.csr"
  {
    echo "basicConstraints=CA:FALSE"
    echo "keyUsage=critical,digitalSignature"
    echo "extendedKeyUsage=$eku"
    [[ -n "$san" ]] && echo "subjectAltName=$san"
  } > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
    -days "$DAYS" -sha256 -extfile "$name.ext" -out "$name.pem" 2>/dev/null
}

issue server     "sentinel"         "DNS:localhost,DNS:sentinel,DNS:secure.localhost,IP:127.0.0.1,IP:::1" serverAuth
issue client     "sentinel-gateway" ""                                                                    clientAuth
issue upstream-c "upstream-c"       "DNS:upstream-c,DNS:localhost,IP:127.0.0.1"                           serverAuth

rm -f ./*.csr ./*.ext ./*.srl
chmod 0644 ./*.pem ./*.key   # see NOTE above
echo "done: $(pwd)"
ls -1
