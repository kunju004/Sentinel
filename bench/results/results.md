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
