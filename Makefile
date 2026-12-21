GO      ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build test race cover vet fmt fmt-check tidy-check lint certs up down smoke smoke-compose bench bench-quick clean

all: fmt-check vet race

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/sentinel ./cmd/sentinel
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/demo-upstream ./cmd/demo-upstream
	$(GO) build -o bin/sentinel-bench ./cmd/sentinel-bench

test:
	$(GO) test ./...

race:
	$(GO) test -race -count=1 ./...

cover:
	$(GO) test -count=1 -coverpkg=./internal/... -coverprofile=coverage.txt ./internal/...
	$(GO) tool cover -func=coverage.txt | tail -1

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

tidy-check:
	$(GO) mod tidy
	git diff --exit-code go.mod go.sum

certs:
	./scripts/gen-certs.sh certs

up: certs
	docker compose up --build

down:
	docker compose down -v

smoke:            ## full-topology test with real binaries (no Docker)
	./scripts/smoke.sh local

smoke-compose: certs   ## same assertions against the Docker Compose stack
	./scripts/smoke.sh compose

bench: build        ## full benchmark run (~3 min); writes bench/results/
	./bin/sentinel-bench -duration 8s -runs 3 -out bench/results

bench-quick: build  ## short run used in CI
	./bin/sentinel-bench -duration 2s -runs 1 -out bench/results

clean:
	rm -rf bin certs coverage.txt bench/results
