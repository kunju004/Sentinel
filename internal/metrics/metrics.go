// Package metrics defines Sentinel's Prometheus instrumentation.
//
// Design rules:
//   - A private Registry (not the global default) so tests are isolated and
//     nothing is exposed that we did not choose.
//   - Every label has a bounded value set: route names come from config,
//     methods are clamped to the standard set, status codes are 3-digit,
//     block reasons/rules are closed enums. A client can never mint new
//     time series by varying a header, path or query.
//   - Upstream health/in-flight are read from the pools at scrape time by a
//     custom Collector, so the gauge cannot drift from reality.
package metrics

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/kunju004/Sentinel/internal/middleware"
	"github.com/kunju004/Sentinel/internal/upstream"
)

// Namespace prefixes every metric.
const Namespace = "sentinel"

// latencyBuckets (seconds) are denser at the low end than the client default:
// a proxy's own overhead lives in the hundreds of microseconds to low
// milliseconds, which the default 5ms first bucket cannot resolve.
var latencyBuckets = []float64{
	.0005, .001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10,
}

// Metrics owns the registry and collectors.
type Metrics struct {
	reg         *prometheus.Registry
	requests    *prometheus.CounterVec
	duration    *prometheus.HistogramVec
	blocked     *prometheus.CounterVec
	inflight    prometheus.Gauge
	transitions *prometheus.CounterVec
}

// New builds the registry. pools feeds the scrape-time upstream gauges.
func New(pools map[string]*upstream.Pool) *Metrics {
	m := &Metrics{
		reg: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace, Name: "requests_total",
			Help: "Requests handled, by matched route, method and response status code.",
		}, []string{"route", "method", "code"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: Namespace, Name: "request_duration_seconds",
			Help:    "End-to-end request latency as seen by the gateway, by route.",
			Buckets: latencyBuckets,
		}, []string{"route"}),
		blocked: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace, Name: "blocked_total",
			Help: "Requests rejected by the gateway itself, by reason (rate_limit, sqli, path_traversal, inspect) and rule.",
		}, []string{"route", "reason", "rule"}),
		inflight: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: Namespace, Name: "requests_in_flight",
			Help: "Requests currently being handled.",
		}),
		transitions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace, Name: "upstream_health_transitions_total",
			Help: "Health state changes of upstream targets, by direction (to=up|down).",
		}, []string{"upstream", "target", "to"}),
	}
	m.reg.MustRegister(
		m.requests, m.duration, m.blocked, m.inflight, m.transitions,
		&poolCollector{pools: pools},
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	return m
}

// Handler serves the Prometheus text exposition format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

// Registry exposes the registry (used by tests and the dashboard check).
func (m *Metrics) Registry() *prometheus.Registry { return m.reg }

// Begin implements middleware.Observer.
func (m *Metrics) Begin() { m.inflight.Inc() }

// End implements middleware.Observer.
func (m *Metrics) End(o middleware.Observation) {
	m.inflight.Dec()
	route := o.Route
	if route == "" {
		route = "none"
	}
	m.requests.WithLabelValues(route, methodLabel(o.Method), strconv.Itoa(o.Status)).Inc()
	m.duration.WithLabelValues(route).Observe(o.Duration.Seconds())
	if o.Blocked != "" {
		reason, rule, ok := strings.Cut(o.Blocked, ":")
		if !ok {
			rule = "none"
		}
		m.blocked.WithLabelValues(route, reason, rule).Inc()
	}
}

// HealthChanged records an upstream target flipping state.
func (m *Metrics) HealthChanged(upstreamName, target string, healthy bool) {
	to := "down"
	if healthy {
		to = "up"
	}
	m.transitions.WithLabelValues(upstreamName, target, to).Inc()
}

// methodLabel clamps arbitrary client-supplied methods to a fixed set.
func methodLabel(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return m
	}
	return "other"
}

var (
	healthyDesc = prometheus.NewDesc(Namespace+"_upstream_healthy",
		"1 if the upstream target is currently considered healthy, else 0.",
		[]string{"upstream", "target"}, nil)
	targetInflightDesc = prometheus.NewDesc(Namespace+"_upstream_requests_in_flight",
		"Requests currently being served by the upstream target.",
		[]string{"upstream", "target"}, nil)
)

// poolCollector reads live pool state on every scrape.
type poolCollector struct{ pools map[string]*upstream.Pool }

func (c *poolCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- healthyDesc
	ch <- targetInflightDesc
}

func (c *poolCollector) Collect(ch chan<- prometheus.Metric) {
	for name, p := range c.pools {
		for _, t := range p.Targets {
			h := 0.0
			if t.Healthy() {
				h = 1
			}
			ch <- prometheus.MustNewConstMetric(healthyDesc, prometheus.GaugeValue, h, name, t.Host())
			ch <- prometheus.MustNewConstMetric(targetInflightDesc, prometheus.GaugeValue, float64(t.Inflight()), name, t.Host())
		}
	}
}
