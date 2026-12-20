#!/usr/bin/env bash
set -euo pipefail
base=${1:-http://localhost:8080}
expected_single=${ATTESTATION_SINGLE_USE_ENABLED:-true}
origin=${ATTESTATION_TEST_ORIGIN:-http://localhost:8080}
audience=${ATTESTATION_TEST_AUDIENCE:-default}
app=${ATTESTATION_TEST_APP:-dev}
exchange_url="$base/attestation/api/v1/exchange"
proof=$(openssl rand -hex 16)
req=$(jq -cn --arg proof "$proof" --arg aud "$audience" --arg app "$app" '{appId:$app,audience:$aud,proof:$proof}')
preflight_headers=$(curl -fsS -D - -o /dev/null -X OPTIONS -H "Origin: $origin" -H 'Access-Control-Request-Method: POST' -H 'Access-Control-Request-Headers: Content-Type' "$exchange_url")
printf '%s\n' "$preflight_headers" | grep -qi "^access-control-allow-origin: $origin"
issued=$(curl -fsS -H "Origin: $origin" -H 'Content-Type: application/json' --data "$req" "$exchange_url")
token=$(jq -er --argjson mode "$expected_single" 'select(.singleUse==$mode) | .token | select(length>0)' <<<"$issued")
target=${ATTESTATION_TEST_TARGET:-"$base/backend"}
target_method=${ATTESTATION_TEST_METHOD:-POST}
expected_first=${ATTESTATION_TEST_STATUS:-200}
present() { curl -sS -o /dev/null -w '%{http_code}' -X "$target_method" -H "X-Attestation-Token: $token" "$target"; }
test "$(present)" = "$expected_first"
if [[ $expected_single == true ]]; then test "$(present)" = 401; else test "$(present)" = "$expected_first"; fi
printf '%s\n' 'Exchange and token lifecycle passed'
