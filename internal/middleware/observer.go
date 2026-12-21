package middleware

import "time"

// Observation is what the access-log layer reports about a finished request.
type Observation struct {
	Route    string // "" if no route matched
	Method   string
	Status   int
	Bytes    int64
	Duration time.Duration
	Blocked  string // "" or "<layer>[:<rule>]", see Info.Blocked
}

// Observer receives request lifecycle events (implemented by the metrics
// package). Defined here so middleware does not depend on Prometheus.
type Observer interface {
	Begin()
	End(Observation)
}
