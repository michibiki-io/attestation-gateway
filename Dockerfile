ARG GO_VERSION=1.27.5
ARG BUILD_COMMIT=unknown
ARG BUILD_VERSION=dev

FROM --platform=$BUILDPLATFORM node:26.15.1-trixie-slim AS frontend
WORKDIR /src/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend ./
RUN npm run check && npm run build

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-trixie AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    /usr/local/go/bin/go mod download

COPY . .
COPY --from=frontend /src/internal/adminui/dist ./internal/adminui/dist
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
ARG BUILD_COMMIT
ARG BUILD_VERSION
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    /usr/local/go/bin/go test ./...
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    set -eux; \
    export CGO_ENABLED=0; \
    export GOOS="${TARGETOS:-linux}"; \
    export GOARCH="${TARGETARCH:-amd64}"; \
    case "${TARGETARCH:-amd64}/${TARGETVARIANT:-}" in \
      arm/v6) export GOARM=6 ;; \
      arm/v7) export GOARM=7 ;; \
    esac; \
    /usr/local/go/bin/go build \
      -trimpath \
      -buildvcs=false \
      -ldflags="-s -w -X github.com/michibiki-io/attestation-gateway/internal/version.value=${BUILD_VERSION:-dev} -X github.com/michibiki-io/attestation-gateway/internal/version.commit=${BUILD_COMMIT:-unknown}" \
      -o /out/attestation-gateway \
      ./cmd/attestation-gateway
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tzdata && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN install -d -o 65532 -g 65532 /var/lib/attestation-gateway
COPY --from=builder /out/attestation-gateway /app/attestation-gateway
ENV AUDIT_SQLITE_PATH=/var/lib/attestation-gateway/audit.db
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/app/attestation-gateway"]
