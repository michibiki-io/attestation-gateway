#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname -- "$0")/.."
export ATTESTATION_IMAGE=${1:?image name}
export COMPOSE_PROJECT_NAME="attestation-native-${GITHUB_RUN_ID:-$$}"
export ATTESTATION_PRIVATE_KEY_B64="$(openssl genpkey -algorithm ED25519 | base64 -w0)"
export ATTESTATION_SINGLE_USE_ENABLED=true
compose=(docker compose -f dev/docker-compose.yml)
trap '"${compose[@]}" down --remove-orphans >/dev/null' EXIT
arch=amd64
if [[ $(uname -m) == aarch64 ]]; then arch=arm64; else test "$(uname -m)" = x86_64; fi
test "$(docker image inspect "$ATTESTATION_IMAGE" --format '{{.Os}}/{{.Architecture}}')" = "linux/$arch"
"${compose[@]}" up --no-build -d
for _ in $(seq 1 60); do
  if "${compose[@]}" exec -T backend python -c "import urllib.request; assert urllib.request.urlopen('http://attestation-gateway:8080/readyz',timeout=2).status == 200" >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 1
done
test "${ready:-false}" = true
"${compose[@]}" exec -T backend python -c "import urllib.request; assert urllib.request.urlopen('http://attestation-gateway:8080/healthz',timeout=2).status == 200"
"${compose[@]}" exec -T attestation-gateway sh -ec 'test "$(id -u)" = 65532; grep -q trixie /etc/os-release; test -s /etc/ssl/certs/ca-certificates.crt; test -f /usr/share/zoneinfo/Asia/Tokyo; test -f /var/lib/attestation-gateway/audit.db'
scripts/e2e-smoke-mock.sh
