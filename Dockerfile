# syntax=docker/dockerfile:1

# ---- build -----------------------------------------------------------------
FROM golang:1.25-bookworm AS build
WORKDIR /src
# Dependencies first so this layer is cached until go.mod/go.sum change.
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
# Static binaries (no cgo) so they run on a distroless base. -trimpath and
# -s -w strip local paths and debug info for smaller, reproducible output.
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/sentinel ./cmd/sentinel \
 && go build -trimpath -ldflags "-s -w" -o /out/demo-upstream ./cmd/demo-upstream

# ---- gateway image ---------------------------------------------------------
# distroless/static: no shell, no package manager, runs as non-root (65532).
FROM gcr.io/distroless/static-debian12:nonroot AS gateway
COPY --from=build /out/sentinel /sentinel
EXPOSE 8080 9090
HEALTHCHECK --interval=5s --timeout=3s --start-period=3s --retries=3 \
  CMD ["/sentinel", "-healthcheck", "http://127.0.0.1:9090/healthz"]
ENTRYPOINT ["/sentinel"]
CMD ["-config", "/etc/sentinel/sentinel.yaml"]

# ---- demo upstream image ---------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot AS demo-upstream
COPY --from=build /out/demo-upstream /demo-upstream
EXPOSE 8080
ENTRYPOINT ["/demo-upstream"]
