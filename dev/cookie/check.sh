#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
export COMPOSE_PROJECT_NAME=ag-cookie-${tmp##*.}
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME,,}
export AG_BIN=$tmp/gateway KEY PROXY_IP=127.0.0.1 ORIGIN=https://localhost
KEY=$(openssl genpkey -algorithm ED25519 | base64 -w0)
go build -o "$AG_BIN" ../../cmd/attestation-gateway
trap 'docker compose down -v; rm -f "$AG_BIN"; rmdir "$tmp"' EXIT
docker compose up -d proxy backend redis siteverify
PROXY_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(docker compose ps -q proxy)")
ORIGIN=https://localhost:$(docker compose port proxy 8443 | cut -d: -f2)
docker compose up -d attestation-gateway
docker compose exec -T attestation-gateway sh -ec 'test "$(id -u)" = 65532; grep -q trixie /etc/os-release'
for i in {1..30}; do
  if curl -ksf "$ORIGIN/attestation/challenge/contact" >/dev/null; then break; fi
  sleep 1
done
docker compose exec -T backend python -c "import urllib.request; assert urllib.request.urlopen('http://attestation-gateway:8080/readyz',timeout=2).status == 200"
node browser.cjs || { docker compose logs proxy attestation-gateway; exit 1; }
