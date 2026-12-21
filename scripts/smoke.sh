#!/usr/bin/env bash
# End-to-end smoke test of the full topology.
#
#   scripts/smoke.sh local     real binaries on localhost, no Docker needed
#   scripts/smoke.sh compose   the actual docker-compose.yml stack (needs Docker)
#
# Both modes run the same assertions against the same gateway config
# (deploy/sentinel.compose.yaml), so "local" is a faithful stand-in when Docker
# is unavailable. Compose mode additionally checks Prometheus and Grafana.
set -uo pipefail

MODE="${1:-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
CERTS="$ROOT/certs"
BIN="${BIN:-$ROOT/bin}"
TMP="$(mktemp -d)"
PIDS=()

pass=0; fail=0
check() { # check <name> <cmd...>
  local name="$1"; shift
  if "$@"; then echo "  ok    $name"; pass=$((pass+1)); else echo "  FAIL  $name"; fail=$((fail+1)); fi
}
section() { echo; echo "== $*"; }

cleanup() {
  if [[ "$MODE" == compose ]]; then docker compose down -v --remove-orphans >/dev/null 2>&1 || true; fi
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

# --- topology --------------------------------------------------------------
if [[ "$MODE" == local ]]; then
  DATA=19443; ADMIN=19090
else
  DATA=8443;  ADMIN=9092
fi
BASE="https://localhost:$DATA"
ADMIN_URL="http://127.0.0.1:$ADMIN"

curlc() { curl -sS --noproxy '*' --cacert "$CERTS/ca.pem" --max-time 10 "$@"; }
code()  { curlc -o /dev/null -w '%{http_code}' "$@" 2>/dev/null; }
body()  { curlc "$@" 2>/dev/null; }
expect_code() { local want="$1"; shift; local got; got="$(code "$@")"; [[ "$got" == "$want" ]] || { echo "        got $got, want $want: $*"; return 1; }; }
expect_body() { local pat="$1"; shift; local b; b="$(body "$@")"; grep -Eq "$pat" <<<"$b" || { echo "        body did not match /$pat/: $b"; return 1; }; }
metric()      { curl -sS --noproxy '*' "$ADMIN_URL/metrics" 2>/dev/null; }
wait_for() { # wait_for <seconds> <cmd...>
  local t="$1"; shift; local end=$((SECONDS+t))
  while (( SECONDS < end )); do "$@" >/dev/null 2>&1 && return 0; sleep 0.3; done; return 1
}

start_upstream() { # start_upstream <name> <port> [tls]
  local name="$1" port="$2"
  if [[ "${3:-}" == tls ]]; then
    NAME="$name" LISTEN="127.0.0.1:$port" CERT_FILE="$CERTS/upstream-c.pem" KEY_FILE="$CERTS/upstream-c.key" \
      CLIENT_CA_FILE="$CERTS/ca.pem" "$BIN/demo-upstream" >"$TMP/$name.log" 2>&1 &
  else
    NAME="$name" LISTEN="127.0.0.1:$port" "$BIN/demo-upstream" >"$TMP/$name.log" 2>&1 &
  fi
  echo $!
}

section "setup ($MODE)"
"$ROOT/scripts/gen-certs.sh" "$CERTS" >/dev/null
if [[ "$MODE" == local ]]; then
  mkdir -p "$BIN"
  go build -o "$BIN/sentinel" ./cmd/sentinel && go build -o "$BIN/demo-upstream" ./cmd/demo-upstream || { echo "build failed"; exit 1; }
  sed -e 's|^listen: ":8443"|listen: "127.0.0.1:19443"|' \
      -e 's|^admin_listen: ":9090"|admin_listen: "127.0.0.1:19090"|' \
      -e 's|http://upstream-a:8080|http://127.0.0.1:19101|' \
      -e 's|http://upstream-b:8080|http://127.0.0.1:19102|' \
      -e 's|https://upstream-c:8443|https://127.0.0.1:19103|' \
      -e "s|/certs/|$CERTS/|g" deploy/sentinel.compose.yaml > "$TMP/gw.yaml"
  PID_A=$(start_upstream upstream-a 19101); PID_B=$(start_upstream upstream-b 19102); PID_C=$(start_upstream upstream-c 19103 tls)
  "$BIN/sentinel" -config "$TMP/gw.yaml" >"$TMP/gw.log" 2>&1 &
  PID_GW=$!
  PIDS+=("$PID_A" "$PID_B" "$PID_C" "$PID_GW")
else
  docker compose up -d --build --wait || { docker compose logs --tail=50; exit 1; }
fi
check "gateway becomes ready (all pools have a healthy target)" wait_for 40 curl -sf --noproxy '*' "$ADMIN_URL/readyz"

section "TLS termination"
check "HTTPS works with the demo CA"                      expect_code 200 "$BASE/api/ping"
check "TLS 1.1 is refused (min_version 1.2)"              bash -c "! curl -sS --noproxy '*' --cacert '$CERTS/ca.pem' --tls-max 1.1 -o /dev/null '$BASE/api/ping' 2>/dev/null"
check "untrusted client (no CA) is rejected"              bash -c "! curl -sS --noproxy '*' -o /dev/null '$BASE/api/ping' 2>/dev/null"

section "routing"
check "path route + prefix strip: upstream sees /ping"    expect_body '"path":"/ping"' "$BASE/api/ping"
check "request reaches a demo upstream"                   expect_body '"upstream":"upstream-[ab]"' "$BASE/api/ping"
seen=$(for i in $(seq 1 20); do body "$BASE/api/ping" | grep -o 'upstream-[ab]'; done | sort -u | wc -l)
check "load is spread over both api targets"              [ "$seen" -eq 2 ]
check "unmatched host+path falls to default route"        expect_code 200 "$BASE/other/page"
check "host route: secure.localhost -> mTLS upstream"     expect_body '"upstream":"upstream-c"' --resolve "secure.localhost:$DATA:127.0.0.1" "https://secure.localhost:$DATA/anything"

section "mutual TLS to upstream"
check "path route to mTLS upstream succeeds"              expect_body '"upstream":"upstream-c"' "$BASE/secure/hello"
check "upstream saw the gateway's client certificate"     expect_body '"client_cert_cn":"sentinel-gateway"' "$BASE/secure/hello"
if [[ "$MODE" == local ]]; then
  check "upstream-c refuses a client WITHOUT a cert"      bash -c "! curl -sS --noproxy '*' --cacert '$CERTS/ca.pem' -o /dev/null https://localhost:19103/ 2>/dev/null"
  check "upstream-c accepts a client WITH the cert"       bash -c "curl -sSf --noproxy '*' --cacert '$CERTS/ca.pem' --cert '$CERTS/client.pem' --key '$CERTS/client.key' -o /dev/null https://localhost:19103/ 2>/dev/null"
fi

section "request inspection"
check "SQLi (UNION SELECT) blocked"                       expect_code 403 "$BASE/api/s?id=1+UNION+SELECT+null,null"
check "SQLi tautology, double-encoded, blocked"           expect_code 403 "$BASE/api/s?id=1%2520or%25201%253D1"
check "SQLi in JSON body blocked"                         expect_code 403 -X POST -H 'Content-Type: application/json' -d '{"u":"x'"'"' or '"'"'1'"'"'='"'"'1"}' "$BASE/api/login"
check "path traversal (encoded) blocked"                  expect_code 403 "$BASE/api/dl?file=%2e%2e%2f%2e%2e%2fetc%2fpasswd"
check "traversal in the URL path blocked"                 expect_code 403 --path-as-is "$BASE/api/a/../../admin"
check "benign 'O'Brien' query allowed"                    expect_code 200 "$BASE/api/s?name=O%27Brien"
check "benign prose with select/union allowed"            expect_code 200 "$BASE/api/s?q=please+select+an+option+from+the+labor+union+list"
check "version-like path v1..2 allowed"                   expect_code 200 "$BASE/api/files/v1..2/report"
check "log_only route: attack passes (but is logged)"     expect_code 200 "$BASE/other?id=1+UNION+SELECT+null,null"
check "blocked response does not echo the payload"        bash -c "! curl -sS --noproxy '*' --cacert '$CERTS/ca.pem' '$BASE/api/s?id=1+UNION+SELECT+null,null' 2>/dev/null | grep -qi union"

section "correlation IDs and forwarding hygiene"
rid=$(curlc -D - -o /dev/null "$BASE/api/ping" 2>/dev/null | tr -d '\r' | awk -F': ' 'tolower($1)=="x-request-id"{print $2}')
check "server generates a 32-hex X-Request-ID"            bash -c "[[ '$rid' =~ ^[0-9a-f]{32}$ ]]"
check "client X-Request-ID is preserved to the upstream"  expect_body '"request_id":"trace-42"' -H 'X-Request-ID: trace-42' "$BASE/api/ping"
check "malformed client X-Request-ID is replaced"         bash -c "! curl -sS --noproxy '*' --cacert '$CERTS/ca.pem' -H 'X-Request-ID: bad id!' '$BASE/api/ping' 2>/dev/null | grep -q 'bad id'"
check "spoofed X-Forwarded-For is not passed through"     bash -c "! curl -sS --noproxy '*' --cacert '$CERTS/ca.pem' -H 'X-Forwarded-For: 6.6.6.6' '$BASE/api/ping' 2>/dev/null | grep -q '6.6.6.6'"

section "observability"
m="$(metric)"
check "metrics: request counter present"                  grep -q '^sentinel_requests_total{' <<<"$m"
check "metrics: SQLi blocks counted by rule"              grep -q '^sentinel_blocked_total{reason="sqli"' <<<"$m"
check "metrics: path-traversal blocks counted"            grep -q '^sentinel_blocked_total{reason="path_traversal"' <<<"$m"
check "metrics: latency histogram present"                grep -q '^sentinel_request_duration_seconds_bucket{' <<<"$m"
check "metrics: 3 upstream targets reported healthy"      bash -c "[ \$(grep -c '^sentinel_upstream_healthy{.*} 1\$' <<<'$m') -eq 3 ]"
if [[ "$MODE" == local ]]; then
  check "access log is JSON with request_id and route"    bash -c "grep -m1 '\"msg\":\"request\"' '$TMP/gw.log' | grep -q '\"request_id\":\"[0-9a-f]\{32\}\".*\"route\":'"
  check "inspection hit is logged with rule and location" bash -c "grep -q '\"where\":\"query\",\"rule\":\"union_select\"' '$TMP/gw.log'"
fi
if [[ "$MODE" == compose ]]; then
  check "Prometheus scrapes the gateway (target up)"      wait_for 60 bash -c "curl -sf --noproxy '*' http://127.0.0.1:9091/api/v1/targets | grep -q '\"health\":\"up\"'"
  check "Prometheus has sentinel_requests_total"          wait_for 60 bash -c "curl -sf --noproxy '*' 'http://127.0.0.1:9091/api/v1/query?query=sentinel_requests_total' | grep -q '\"status\":\"success\".*sentinel_requests_total'"
  check "Grafana datasource provisioned (uid prometheus)" wait_for 60 bash -c "curl -sf --noproxy '*' -u admin:\${GRAFANA_ADMIN_PASSWORD:-admin} http://127.0.0.1:3000/api/datasources/uid/prometheus >/dev/null"
  check "Grafana dashboard provisioned"                   wait_for 60 bash -c "curl -sf --noproxy '*' -u admin:\${GRAFANA_ADMIN_PASSWORD:-admin} 'http://127.0.0.1:3000/api/search?query=Sentinel' | grep -q 'Sentinel Gateway'"
fi

section "rate limiting (api route: 50/s, burst 100, per client IP)"
sleep 3  # earlier checks spent tokens from this client's bucket; let it refill to full (100 tokens / 50 per s)
codes=$(curlc -o /dev/null -w '%{http_code}\n' "$BASE/api/rl?[1-400]" 2>/dev/null)
ok=$(grep -c '^200$' <<<"$codes"); limited=$(grep -c '^429$' <<<"$codes")
echo "        400 rapid requests -> $ok x 200, $limited x 429"
check "burst of ~100 admitted"                            [ "$ok" -ge 95 ] && [ "$ok" -le 170 ]
check "excess requests get 429"                           [ "$limited" -ge 200 ]
# Read headers from inside a burst: a lone follow-up request could land after a token refilled.
retry_hdrs=$(curlc -D - -o /dev/null "$BASE/api/rl?[1-300]" 2>/dev/null | tr -d '\r' | grep -ci '^retry-after: [0-9]')
check "429 responses carry Retry-After"                   [ "$retry_hdrs" -ge 1 ]
check "other routes are unaffected by the api limiter"    expect_code 200 "$BASE/secure/hello"
sleep 3  # the burst above drained the api bucket; let it refill before the failover test

section "failover and recovery"
if [[ "$MODE" == local ]]; then
  kill "$PID_B"; wait "$PID_B" 2>/dev/null
else
  docker compose stop upstream-b >/dev/null 2>&1
fi
fails=0; for i in $(seq 1 30); do [[ "$(code "$BASE/api/ping")" == 200 ]] || fails=$((fails+1)); done
check "30 requests right after killing upstream-b: all 200 (retry masks it)" [ "$fails" -eq 0 ]
check "health checker marks upstream-b down"              wait_for 15 bash -c "curl -s --noproxy '*' $ADMIN_URL/metrics | grep -Eq '^sentinel_upstream_healthy\{target=\"[^\"]*(19102|upstream-b:8080)\",upstream=\"api\"\} 0'"
check "only upstream-a serves while b is down"            bash -c "[ \$(for i in 1 2 3 4 5 6; do curl -s --noproxy '*' --cacert '$CERTS/ca.pem' '$BASE/api/ping'; done | grep -o 'upstream-[ab]' | sort -u | tr -d '\n') = upstream-a ]"
check "gateway stays ready with one pool member down"     curl -sf --noproxy '*' -o /dev/null "$ADMIN_URL/readyz"
if [[ "$MODE" == local ]]; then
  PID_B=$(start_upstream upstream-b 19102); PIDS+=("$PID_B")
else
  docker compose start upstream-b >/dev/null 2>&1
fi
check "upstream-b is marked healthy again after restart"  wait_for 30 bash -c "curl -s --noproxy '*' $ADMIN_URL/metrics | grep -Eq '^sentinel_upstream_healthy\{target=\"[^\"]*(19102|upstream-b:8080)\",upstream=\"api\"\} 1'"

if [[ "$MODE" == local ]]; then
  section "graceful shutdown"
  kill -TERM "$PID_GW"
  check "SIGTERM exits cleanly within 10s"                wait_for 10 bash -c "! kill -0 $PID_GW 2>/dev/null"
  check "shutdown is logged"                              grep -q '"msg":"shutting down"' "$TMP/gw.log"
fi

echo
echo "result: $pass passed, $fail failed"
[[ "$fail" -eq 0 ]]
