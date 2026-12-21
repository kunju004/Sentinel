package main

import (
	"context"
	"crypto/tls"
	"net/http"
)

const reqPath = "/api/items?q=blue+running+shoes&page=2"

// reqHeaders are sent on every request in every scenario, "direct" included.
// A realistic User-Agent and Cookie matter: with SQLi inspection on, they are
// scanned too.
func reqHeaders() http.Header {
	h := http.Header{}
	h.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36")
	h.Set("Cookie", "session=9f8e7d6c5b4a; theme=dark; lang=en-US")
	h.Set("Accept", "application/json")
	return h
}

// target is a running request path under test.
type target struct {
	url    string
	cliTLS *tls.Config // nil for plain HTTP
	stop   func()
}

// scenario describes one request path; setup starts whatever it needs.
type scenario struct {
	name  string
	desc  string
	setup func(ctx context.Context, upURL string) (target, error)
}

// scenarios, ordered from "no gateway" to "everything on". The delta between
// neighbours isolates the cost of each layer.
var scenarios = []scenario{
	{
		name: "direct",
		desc: "client -> upstream (baseline, no gateway)",
		setup: func(ctx context.Context, up string) (target, error) {
			return target{url: up + reqPath, stop: func() {}}, nil
		},
	},
	{
		name: "proxy-core",
		desc: "router + httputil.ReverseProxy + pool/balancer only",
		setup: func(ctx context.Context, up string) (target, error) {
			return gatewayTarget(ctx, up, routePlain, layerCore, false)
		},
	},
	{
		name: "gateway",
		desc: "+ request ID, JSON access log, recover, Prometheus metrics",
		setup: func(ctx context.Context, up string) (target, error) {
			return gatewayTarget(ctx, up, routePlain, layerGateway, false)
		},
	},
	{
		name: "gateway+limit+inspect",
		desc: "+ token-bucket rate limit and SQLi/path-traversal inspection on the route",
		setup: func(ctx context.Context, up string) (target, error) {
			return gatewayTarget(ctx, up, routeFull, layerGateway, false)
		},
	},
	{
		name: "gateway+limit+inspect+tls",
		desc: "same, with TLS termination (client -> gateway over TLS 1.2+, keep-alive)",
		setup: func(ctx context.Context, up string) (target, error) {
			return gatewayTarget(ctx, up, routeFull, layerGateway, true)
		},
	},
}

func gatewayTarget(ctx context.Context, upURL, route string, l layer, withTLS bool) (target, error) {
	cfg, err := parseCfg(upURL, route)
	if err != nil {
		return target{}, err
	}
	h, err := buildGateway(ctx, cfg, l)
	if err != nil {
		return target{}, err
	}
	if !withTLS {
		addr, stop, err := startServer(h, nil)
		return target{url: "http://" + addr + reqPath, stop: stop}, err
	}
	srvTLS, cliTLS, cleanup, err := ephemeralTLS()
	if err != nil {
		return target{}, err
	}
	addr, stop, err := startServer(h, srvTLS)
	if err != nil {
		cleanup()
		return target{}, err
	}
	return target{url: "https://" + addr + reqPath, cliTLS: cliTLS, stop: func() { stop(); cleanup() }}, nil
}
