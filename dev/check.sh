#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname -- "$0")"
if [[ -z ${ATTESTATION_PRIVATE_KEY_B64:-} ]]; then
  ATTESTATION_PRIVATE_KEY_B64=$(openssl genpkey -algorithm ED25519 | base64 -w0)
  export ATTESTATION_PRIVATE_KEY_B64
fi
docker compose up --build -d
for ((i=0;i<60;i++)); do
  if curl -fsS http://localhost:8080/ >/dev/null; then break; fi
  sleep 1
done
../scripts/e2e-smoke-mock.sh http://localhost:8080
