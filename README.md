# Sentinel

[![CI](https://github.com/kunju004/Sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/kunju004/Sentinel/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/go-1.24-00ADD8)
![License](https://img.shields.io/badge/license-MIT-green)

Sentinel is an API gateway / reverse proxy written in Go. It routes by host and
path, balances across upstream pools with health checks and failover,
rate-limits with token buckets, inspects requests for SQL-injection and
path-traversal patterns, terminates TLS (with optional mTLS to upstreams), and
exposes Prometheus metrics, a Grafana dashboard and structured JSON logs with
correlation IDs.

It is a portfolio project built to be **read and explained**: stdlib-first, two
third-party dependencies, no feature I can't walk through line by line. It is
not a replacement for Envoy, NGINX or a WAF. [What is production-grade and what is a
demo](#honest-scope) is spelled out below, and so is [everything the benchmarks do
and don't show](#benchmarks).

## Contents

- [Architecture](#architecture) · [Quickstart](#quickstart) · [Configuration](#configuration)
- [Features in detail](#features-in-detail) · [Honest scope](#honest-scope) · [Known limitations](#known-limitations)
- [Benchmarks](#benchmarks) · [Testing and CI](#testing-and-ci) · [Dependencies](#dependencies) · [Design notes](#design-notes)

## Architecture

```
                      ┌───────────────────────── Sentinel ──────────────────────────┐
                      │                                                             │
  client ──TLS──▶  RequestID ▶ AccessLog+metrics ▶ Recover ▶ Router ──┐             │
                      │                                              │ route       │
                      │                  ┌───────────────────────────┘             │
                      │                  ▼                                         │
                      │        RateLimit ▶ Inspect ▶ ReverseProxy (Rewrite)        │
                      │            429        403/413        │                     │
                      │                                      ▼                     │
                      │                         Pool (RoundTripper)                │
                      │                  balance ▶ failover on dial error          │
                      └──────────────────────────────────────┬─────────────────────┘
                                                             │  HTTP or mTLS
                                           ┌─────────────────┼────────────────┐
                                           ▼                 ▼                ▼
                                       upstream-a        upstream-b       upstream-c
                                            ▲ health-check goroutine per target

  admin listener (:9090): /metrics  /healthz  /readyz
```

Why this order: the limiter runs **before** inspection so a flood is shed
before any body is buffered; the request ID and access log are outermost so
every response, including panics (500) and blocks (403/429), is logged and
counted.

```
cmd/
  sentinel/         gateway binary (-config, -check, -version, -healthcheck)
  demo-upstream/    tiny echo/slow/status backend for the demo and tests
  sentinel-bench/   load + overhead + limiter-accuracy harness
internal/
  config/           strict YAML, defaults, aggregated validation errors
  router/           host/path matching (immutable, 100% covered)
  upstream/         Pool: balancing, failover, health checks, transport
  proxy/            httputil.ReverseProxy wiring, error→status mapping
  ratelimit/        sharded token buckets, client keying
  inspect/          URL normalisation, SQLi rules, traversal rules
  middleware/       request ID, access log, recover, rate limit, inspect
  metrics/          private Prometheus registry + live pool collector
  tlsutil/          server TLS and upstream mTLS builders
  server/           assembles everything; admin mux; graceful shutdown
deploy/             compose gateway config, Prometheus, Grafana (dashboard JSON)
scripts/            gen-certs.sh (openssl), smoke.sh (45 end-to-end checks)
```

## Quickstart

Requirements: Go 1.24+, `openssl`, and Docker with Compose for the full stack.

```bash
make certs            # generate a throwaway CA + server/client certs into ./certs (gitignored)
docker compose up --build
```

| What | Where |
|---|---|
| Gateway (TLS) | https://localhost:8443 |
| Grafana (demo login `admin`/`admin`) | http://localhost:3000, dashboard "Sentinel Gateway" |
| Prometheus | http://localhost:9091 |
| Gateway admin (`/metrics`, `/healthz`, `/readyz`) | http://localhost:9092 |

```bash
curl --cacert certs/ca.pem https://localhost:8443/api/                       # balanced a/b
curl --cacert certs/ca.pem "https://localhost:8443/api/?id=1%20UNION%20SELECT%20*%20FROM%20users"   # 403
curl --cacert certs/ca.pem "https://localhost:8443/api/../../etc/passwd" --path-as-is               # 403
curl --cacert certs/ca.pem https://localhost:8443/secure/                    # gateway → upstream over mTLS
curl --cacert certs/ca.pem --resolve secure.localhost:8443:127.0.0.1 https://secure.localhost:8443/   # host-based route
```

Other targets:

```bash
make test             # unit + integration tests
make race             # same under the race detector
make cover            # coverage report
make smoke            # 45 end-to-end assertions against the real binary (no Docker needed)
make smoke-compose    # the same against the Compose stack
make bench            # full benchmark (~6 min), writes bench/results/
make bench-quick      # 1-run smoke version
```

Run just the binary against your own backends: `go run ./cmd/sentinel -config configs/sentinel.yaml`.
Validate a config without starting: `sentinel -check -config file.yaml`.

## Configuration

YAML, parsed strictly (unknown keys are errors), defaults applied before
validation, and **all** validation errors are reported together. A complete,
commented example is [`deploy/sentinel.compose.yaml`](deploy/sentinel.compose.yaml).

```yaml
listen: ":8443"
admin_listen: ":9090"
tls: { cert_file: ..., key_file: ..., min_version: "1.2" }   # omit => plain HTTP
log: { level: info }                                          # debug|info|warn|error
limits: { max_body_bytes: 1048576, read_header_timeout: 5s, idle_timeout: 60s }

upstreams:
  - name: api
    strategy: least_conn              # round_robin (default) | least_conn
    retries: 1                        # extra attempts, connect failures only
    request_timeout: 5s
    targets: [{ url: "http://a:8080" }, { url: "http://b:8080" }]
    health_check: { path: /healthz, interval: 2s, timeout: 1s,
                    unhealthy_threshold: 2, healthy_threshold: 2 }
    tls: { ca_file: ..., cert_file: ..., key_file: ..., server_name: ... }   # mTLS to upstream

routes:
  - name: api
    match: { host: "*.example.com", path_prefix: "/api/" }    # both optional
    upstream: api
    strip_prefix: /api
    rate_limit: { rate: 50, burst: 100, key: ip }             # key: ip | header:<Name>
    inspect: { sql_injection: true, path_traversal: true, mode: block }   # block | log_only
```

Route precedence: exact host > one-label wildcard host > no host; then longest
path prefix; then file order. Health-check timeout must be shorter than its interval (validated).

## Features in detail

**Routing and pools.** `httputil.ReverseProxy` with `Rewrite` (not the older
`Director`), so client-supplied `X-Forwarded-*` are replaced, not appended to.
The upstream `Pool` is an `http.RoundTripper`: it picks a healthy target
(round-robin, or fewest in-flight requests), and retries on another target
**only** when it is provably safe: a dial error (nothing was sent), an
idempotent method, no request body, a live context, and retry budget left. After
any response bytes, it never retries. Errors map to: 503 no healthy upstream, 504 timeout, 499 client
went away, 413 body too large, 502 otherwise.

**Health checks.** One goroutine per target with consecutive-success/failure
thresholds (hysteresis) so a single blip doesn't flap a target. Targets start
healthy (optimistic) so the gateway serves immediately; the first failed
checks take bad targets out.

**Rate limiting.** Token bucket with lazy refill (no timers), 64 mutex-guarded
shards keyed by FNV-1a, a periodic lossless sweep of full buckets and a hard
key cap that **fails closed** when reached. The client key is the TCP peer
address, deliberately **not** `X-Forwarded-For`, which a client can forge to
mint unlimited identities. IPv6 clients are grouped by /64 (one subscriber owns
the whole /64). `header:<Name>` keys on an API-key header and falls back to the
IP when absent.

**Inspection.** Input is normalised first (bounded URL-decoding up to 3 rounds,
lenient so a stray `%zz` can't stop decoding; SQL comments → space; whitespace
collapsed; lowercased; JSON decoded so `\u0027` is seen as `'`). Rules require
SQL *structure*, not bare keywords, so `"please select a union"` or an
`O'Brien` don't fire: `union_select`, `tautology` (identical operands),
`quote_comment`, `stacked_query`, `time_delay`, `info_schema`, `select_function`,
`select_star_from`. Traversal compares whole path *segments* (`..`, `..;`, long
dot-only segments), overlong UTF-8 and NUL bytes, so `/files/a..b` is fine.
Scope: path, query, `User-Agent`/`Referer`/`Cookie` (SQLi) and urlencoded / JSON / text bodies.
Each rule has a substring prefilter: clean input costs ~0.4 µs.
`mode: log_only` logs and counts but doesn't block, for rolling out a filter safely.

**TLS.** Server TLS 1.2/1.3 from files loaded at start. Upstream mTLS: the
gateway verifies the upstream against `ca_file` and presents `cert_file`.
There is intentionally **no** `insecure_skip_verify` option.

**Observability.** One JSON log line per request (method, path without query,
status, bytes, duration, route, upstream, request ID, block layer/rule). A
client `X-Request-ID` is honoured only if it is ≤64 chars of `[A-Za-z0-9._-]`;
otherwise a fresh one is generated, and it's echoed on the response. Metrics (private registry):

| Metric | Labels |
|---|---|
| `sentinel_requests_total` | route, method, code |
| `sentinel_request_duration_seconds` (histogram, from 0.5 ms) | route |
| `sentinel_blocked_total` | route, reason, rule |
| `sentinel_requests_in_flight` | |
| `sentinel_upstream_healthy` / `_requests_in_flight` | upstream, target |
| `sentinel_upstream_health_transitions_total` | upstream, target, to |

Methods are clamped to a fixed set and routes are config-defined, so label
cardinality is bounded no matter what clients send. A test asserts that every
metric the Grafana dashboard queries is actually exposed.

## Honest scope

| Production-grade (tested, designed for it) | Demo / not done |
|---|---|
| Routing, pools, failover rules, graceful shutdown | **No** hot config reload or certificate rotation: restart to change either |
| Token-bucket limiter: sharded, bounded memory, tested under `-race` | Rate limiting is **per-instance**: no shared state across gateway replicas |
| Metrics and logs are bounded-cardinality, secret-free | Admin endpoints are **unauthenticated** (bound to 127.0.0.1 in Compose) |
| Strict config validation | Grafana `admin`/`admin` and 0644 demo keys are for the demo stack only |
| Upstream TLS verification is always on | No HTTP/2 exercised to upstreams, no gRPC, no WebSocket tests (streaming/SSE and upgrades are passed through and SSE is tested) |
| | **Inspection is heuristic**: it's defence in depth, not a WAF |

## Known limitations

These are pinned by tests where possible (`KnownLimitations` in the inspect
tests asserts what is *not* detected so the README can't drift from the code).

- **Failover is connect-time only.** If a target dies mid-request the client gets a 502; non-idempotent requests and requests with bodies are never replayed.
- Targets start optimistically healthy, so the first requests after a cold start can hit a down target (and fail over if idempotent).
- **Inspection evasion that is known to work**: comment-split keywords (`UN/**/ION`), `char()`-built strings, fullwidth-Unicode quotes, non-tautology comparisons (`1 or 5>3`), 4+ levels of encoding. Multipart and binary bodies are **not** inspected. Inspected bodies over 64 KiB get 413 in block mode (rather than letting padding bypass the filter). False positives are possible on text that genuinely contains SQL (e.g. a blog about SQL); use `log_only` first.
- The rate limiter keys on the TCP peer. Behind a trusted load balancer every client shares its IP, so a proxy-protocol / trusted-proxy mode would be needed. It is not implemented, on purpose, rather than trusting a spoofable header.
- Histogram quantiles in Grafana are interpolated from buckets; the benchmark tables below use exact percentiles.
- CI and the Docker images were authored in a sandbox without a Docker daemon. The Go code, the live-binary smoke test and the config were run there; the container build and the `compose` CI job are exercised by GitHub Actions, not by me locally.

## Benchmarks

_Measured 2026-12-21 08:22 UTC at commit `0fcb216` — Intel(R) Xeon(R) Processor, linux/amd64, 2 logical CPUs, GOMAXPROCS=2, go1.24.7._

### Latency and throughput

8s measurement window after 1s warmup; median of 3 runs (by req/s); exact percentiles over every request.

| Scenario | Workers | req/s | p50 | p95 | p99 | p99.9 | max | errors |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| direct | 1 | 45336 | 14 µs | 46 µs | 92 µs | 422 µs | 3.43 ms | 0 |
| direct | 32 | 68003 | 407 µs | 811 µs | 2.44 ms | 4.69 ms | 8.95 ms | 0 |
| proxy-core | 1 | 20598 | 33 µs | 98 µs | 185 µs | 1.38 ms | 5.50 ms | 0 |
| proxy-core | 32 | 30664 | 911 µs | 2.52 ms | 4.12 ms | 5.79 ms | 8.61 ms | 0 |
| gateway | 1 | 18349 | 38 µs | 110 µs | 212 µs | 1.51 ms | 4.07 ms | 0 |
| gateway | 32 | 27462 | 1.02 ms | 2.84 ms | 4.19 ms | 6.19 ms | 8.97 ms | 0 |
| gateway+limit+inspect | 1 | 14896 | 47 µs | 136 µs | 252 µs | 1.75 ms | 4.10 ms | 0 |
| gateway+limit+inspect | 32 | 22717 | 1.25 ms | 3.32 ms | 4.70 ms | 6.45 ms | 9.70 ms | 0 |
| gateway+limit+inspect+tls | 1 | 14409 | 49 µs | 138 µs | 256 µs | 1.82 ms | 3.71 ms | 0 |
| gateway+limit+inspect+tls | 32 | 22152 | 1.30 ms | 3.15 ms | 4.33 ms | 6.40 ms | 9.22 ms | 0 |

### Gateway overhead vs direct-to-upstream

| Scenario | Workers | Δ p50 | Δ p95 | Δ p99 | Throughput vs direct |
|---|--:|--:|--:|--:|--:|
| proxy-core | 1 | +19 µs | +52 µs | +93 µs | 45% |
| proxy-core | 32 | +503 µs | +1.71 ms | +1.69 ms | 45% |
| gateway | 1 | +23 µs | +63 µs | +120 µs | 40% |
| gateway | 32 | +609 µs | +2.03 ms | +1.75 ms | 40% |
| gateway+limit+inspect | 1 | +33 µs | +90 µs | +160 µs | 33% |
| gateway+limit+inspect | 32 | +838 µs | +2.51 ms | +2.26 ms | 33% |
| gateway+limit+inspect+tls | 1 | +34 µs | +92 µs | +164 µs | 32% |
| gateway+limit+inspect+tls | 32 | +888 µs | +2.34 ms | +1.89 ms | 33% |

Scenarios:

- `direct` — client -> upstream (baseline, no gateway)
- `proxy-core` — router + httputil.ReverseProxy + pool/balancer only
- `gateway` — + request ID, JSON access log, recover, Prometheus metrics
- `gateway+limit+inspect` — + token-bucket rate limit and SQLi/path-traversal inspection on the route
- `gateway+limit+inspect+tls` — same, with TLS termination (client -> gateway over TLS 1.2+, keep-alive)

### Rate-limiter accuracy under concurrency

Each client is offered far more load than its limit for 5s. `ideal = burst + rate × T` is the most a token bucket can admit; error is (admitted − ideal) / ideal.

| Test | Limit (rate / burst) | Workers | Clients | Offered | Admitted | Ideal | Error | Worst single client | Tolerance | |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|---|
| limiter, 1 key | 1000/s / 100 | 1 | 1 | 38538399 | 5099 | 5100 | -0.02% | — | ±2% | pass |
| limiter, 1 key | 1000/s / 100 | 8 | 1 | 11937838 | 5099 | 5100 | -0.02% | — | ±2% | pass |
| limiter, 1 key | 1000/s / 100 | 64 | 1 | 12800853 | 5099 | 5100 | -0.02% | — | ±2% | pass |
| limiter, 1 key | 20000/s / 2000 | 64 | 1 | 11598121 | 101999 | 102000 | -0.00% | — | ±2% | pass |
| limiter, 1000 keys | 50/s / 10 | 32 | 1000 | 26024393 | 259000 | 260000 | -0.38% | -0.38% | ±3% | pass |
| HTTP gateway, 1 client IP | 1000/s / 100 | 32 | 1 | 70783 | 5100 | 5101 | -0.02% | — | ±5% | pass |
| HTTP gateway, 4 API keys | 200/s / 20 | 32 | 4 | 71742 | 4071 | 4081 | -0.25% | -0.42% | ±5% | pass |

### Microbenchmarks

`go test -run '^$' -bench . -benchmem ./internal/...` on the same machine:

```
cpu: Intel(R) Xeon(R) Processor
BenchmarkSQLInjection_Clean-2    	 2708836	       438.5 ns/op	     144 B/op	       3 allocs/op
BenchmarkSQLInjection_Attack-2   	 1748894	       689.8 ns/op	     192 B/op	       3 allocs/op
BenchmarkPathTraversal_Clean-2   	 4049361	       288.8 ns/op	      80 B/op	       1 allocs/op
cpu: Intel(R) Xeon(R) Processor
BenchmarkNewID-2     	21147997	        55.36 ns/op	      64 B/op	       2 allocs/op
BenchmarkValidID-2   	45267044	        26.66 ns/op	       0 B/op	       0 allocs/op
cpu: Intel(R) Xeon(R) Processor
BenchmarkAllow_OneKeyParallel-2     	11935536	       108.1 ns/op	       0 B/op	       0 allocs/op
BenchmarkAllow_ManyKeysParallel-2   	10418998	       114.3 ns/op	       0 B/op	       0 allocs/op
BenchmarkAllow_Serial-2             	16093102	        75.02 ns/op	       0 B/op	       0 allocs/op
cpu: Intel(R) Xeon(R) Processor
BenchmarkMatch_20Routes-2   	 7763102	       151.3 ns/op	       0 B/op	       0 allocs/op
cpu: Intel(R) Xeon(R) Processor
BenchmarkPick_RoundRobin-2   	17464042	        78.74 ns/op	       0 B/op	       0 allocs/op
BenchmarkPick_LeastConn-2    	14700852	        90.45 ns/op	       0 B/op	       0 allocs/op
```

**How to read the numbers, honestly.** The client, the gateway and the
upstream all run in one process on a **2-vCPU shared VM**, so they compete for
the same two cores. That depresses every throughput figure (the "direct" row
itself is limited by the load generator) and makes the *percentage* of direct
throughput a worst case for the gateway, not a capacity measure. The numbers
that transfer best are the **single-worker latency deltas** (the added
per-request cost) and the **limiter accuracy**. Run-to-run spread at 32
workers was 10–23% on this box, so don't read differences smaller than that
between scenarios at c=32. Loopback means no network latency; real deployments will see the gateway's overhead
as a much smaller fraction of total time. The benchmark runs in CI too
(shorter windows), where numbers will differ again: compare ratios, not absolutes.

Reproduce: `make bench`. Raw data: [`bench/results/results.json`](bench/results/results.json).

## Testing and CI

- Table-driven tests throughout. The inspection filters have **true- and false-positive tables** (attack payloads that must block, legitimate-but-suspicious input that must not) plus the pinned limitations list.
- Full-pipeline tests in `internal/server` exercise the real handler chain: blocking, `log_only`, body replay after inspection, oversize bodies, rate limiting, correlation IDs, access-log fields, SSE streaming, a concurrent race test, and a metrics end-to-end check.
- A real mTLS handshake test (accept + 3 reject cases); failover/health-hysteresis tests with fake upstreams; limiter tests including concurrency.
- `scripts/smoke.sh` drives the **built binary** with 45 assertions (TLS, mTLS, routing, filters, request IDs, metrics, rate limit, failover and recovery, graceful shutdown).
- Coverage across `./internal/...`: ~90% (per package: router and tlsutil 100%, inspect 98.8%, ratelimit 91%, config 89%, upstream 85%).
- Mutation spot-checks were done by hand on the riskiest tests (e.g. renaming a metric must fail the dashboard test).

GitHub Actions ([`ci.yml`](.github/workflows/ci.yml)): `go mod tidy` check, `gofmt`, build, `go vet`, `go test -race` with coverage; the local smoke test; the benchmark (microbenchmarks + harness, results in the run summary and as an artifact); and a Compose job that generates certs, validates and boots the stack and runs the smoke test against it. Dependabot covers Go modules, Actions and Docker.

## Dependencies

| Module | Why |
|---|---|
| `gopkg.in/yaml.v3` | The standard library has no YAML parser. Chosen for `KnownFields` strict decoding. |
| `github.com/prometheus/client_golang` v1.23.2 | The reference Prometheus client; writing a correct exposition format and histograms by hand isn't worth it. Pinned to 1.23.x because 1.25 needs a newer Go than 1.24. |

Everything else (proxying, TLS, logging with `log/slog`, routing, rate limiting,
inspection, health checks) is the standard library.

## Design notes

Questions I expect to be asked, with the short answers:

- **Why `Rewrite`, not `Director`?** With `Director` the proxy appends to client-supplied `X-Forwarded-*`, so they can be forged, and hop-by-hop headers are removed only after `Director` runs. `Rewrite` receives separate inbound and outbound requests, strips hop-by-hop headers first, and `SetXForwarded()` replaces rather than appends.
- **Why is retry so restrictive?** Replaying a request the upstream may have partly processed duplicates side effects. A dial error proves nothing was sent; anything else is ambiguous.
- **Why shard the limiter?** One mutex serialises all clients; 64 shards cut contention to the keys that collide. The benchmark shows a single hot key still costs ~110 ns/op under parallel load, and many keys the same.
- **Why lazy refill?** No goroutine/timer per bucket: on each `Allow`, add `elapsed×rate` tokens (capped at burst). Idle buckets cost nothing and are swept when full (full = indistinguishable from new, so deleting is lossless).
- **Why `ideal = burst + rate×T` in the accuracy test?** It's the most any token bucket can admit in a window; admitting *more* is a bug (race), *much less* is over-throttling. Errors observed are slightly negative (whole-token quantisation), never positive.
- **Why fail closed at the key cap?** Otherwise an attacker rotating IPv6 sources could grow memory without bound or evict legitimate buckets.
- **Why 413 on large inspected bodies?** Otherwise `<64KiB of padding> + payload` evades a bounded scan.
- **Why not trust `X-Forwarded-For`?** Any client can set it; using it as a limiter key lets one client look like a million.

## License

MIT, see [LICENSE](LICENSE).
