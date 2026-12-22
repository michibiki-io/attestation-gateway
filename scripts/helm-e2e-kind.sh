#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname -- "$0")/.."
image=${ATTESTATION_IMAGE:-attestation-gateway:kind-e2e}
cluster=${KIND_CLUSTER:-attestation-e2e-$$}
audit_driver=${KIND_E2E_AUDIT_STORAGE:-sqlite}
work=$(mktemp -d)
created=false
cleanup() {
  if [[ $created == true ]]; then
    KIND_EXPERIMENTAL_PROVIDER=docker kind delete cluster --name "$cluster" >/dev/null || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
export KUBECONFIG="$work/kubeconfig"
if [[ ${ATTESTATION_PREBUILT:-false} != true ]]; then docker build -t "$image" .; fi
kind create cluster --name "$cluster" --kubeconfig "$KUBECONFIG" --wait 120s
created=true
kind load docker-image "$image" --name "$cluster"
kubectl create namespace attestation-e2e
kube() { kubectl -n attestation-e2e "$@"; }
kube create configmap siteverify --from-file=siteverify.py=dev/siteverify.py
kube apply -f - <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata: {name: siteverify}
spec:
  selector: {matchLabels: {app: siteverify}}
  template:
    metadata: {labels: {app: siteverify}}
    spec:
      containers:
        - name: server
          image: python:3.13.18-alpine3.24
          command: [python, /test/siteverify.py]
          ports: [{containerPort: 8080}]
          volumeMounts: [{name: mock, mountPath: /test, readOnly: true}]
      volumes:
        - name: mock
          configMap: {name: siteverify}
---
apiVersion: v1
kind: Service
metadata: {name: siteverify}
spec:
  selector: {app: siteverify}
  ports: [{port: 8080}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: redis}
spec:
  selector: {matchLabels: {app: redis}}
  template:
    metadata: {labels: {app: redis}}
    spec:
      containers:
        - name: redis
          image: redis:7-alpine
          args: [--maxmemory-policy, noeviction]
          ports: [{containerPort: 6379}]
---
apiVersion: v1
kind: Service
metadata: {name: redis}
spec:
  selector: {app: redis}
  ports: [{port: 6379}]
YAML
kube rollout status deployment/siteverify --timeout=120s
kube rollout status deployment/redis --timeout=120s
kube run backend --image=python:3.13.18-alpine3.24 --labels=app=backend --command -- sleep 1200
kube wait --for=condition=Ready pod/backend --timeout=120s
openssl genpkey -algorithm ED25519 > "$work/signing.pem"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/tls.key" -out "$work/tls.crt" -days 1   -subj /CN=attestation-gateway -addext subjectAltName=DNS:attestation-gateway 2>/dev/null
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > "$work/backend-a"
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > "$work/backend-b"
printf '%s' dev-dummy > "$work/turnstile"
case "$audit_driver" in
  sqlite) ;;
  postgres)
    kube run audit-db --image=postgres:17 --env=POSTGRES_PASSWORD=test-db --env=POSTGRES_DB=audit
    kube expose pod audit-db --port=5432
    kube wait --for=condition=Ready pod/audit-db --timeout=120s
    for i in $(seq 1 30); do
      if kube exec audit-db -- pg_isready -U postgres -d audit >/dev/null; then break; fi
      sleep 1
    done
    printf '%s' 'postgres://postgres:test-db@audit-db:5432/audit?sslmode=disable' > "$work/audit-dsn"
    ;;
  mariadb)
    kube run audit-db --image=mariadb:11.4 --env=MARIADB_ROOT_PASSWORD=test-db --env=MARIADB_DATABASE=audit
    kube expose pod audit-db --port=3306
    kube wait --for=condition=Ready pod/audit-db --timeout=120s
    for i in $(seq 1 30); do
      if kube exec audit-db -- healthcheck.sh --connect --innodb_initialized >/dev/null; then break; fi
      sleep 1
    done
    printf '%s' 'root:test-db@tcp(audit-db:3306)/audit' > "$work/audit-dsn"
    ;;
  *) exit 2 ;;
esac
files=(--from-file="signing.pem=$work/signing.pem" --from-file="TURNSTILE_SECRET_KEY=$work/turnstile"
  --from-file="tls.crt=$work/tls.crt" --from-file="tls.key=$work/tls.key"
  --from-file="backend-a=$work/backend-a" --from-file="backend-b=$work/backend-b")
if [[ -f $work/audit-dsn ]]; then files+=(--from-file="AUDIT_DSN=$work/audit-dsn"); fi
kube create secret generic gateway-test "${files[@]}"
cat > "$work/values.yaml" <<YAML
fullnameOverride: attestation-gateway
image:
  repository: ${image%:*}
  tag: ${image##*:}
  pullPolicy: Never
persistence: {enabled: false}
existingSecret: gateway-test
secretKeys: []
config: {ATTESTATION_ENV: test, AUDIT_DRIVER: $audit_driver}
gatewayConfig:
  version: 1
  allowEmptyRegistrations: true
  token:
    issuer: https://attest.ci.example.com
    activeKid: ci-key
    privateKeyFile: /run/test/signing.pem
extraVolumes:
  - name: test
    secret: {secretName: gateway-test}
extraVolumeMounts:
  - {name: test, mountPath: /run/test, readOnly: true}
YAML
if [[ $audit_driver != sqlite ]]; then
  cat >> "$work/values.yaml" <<'YAML'
extraEnv:
  - name: AUDIT_DSN
    valueFrom:
      secretKeyRef: {name: gateway-test, key: AUDIT_DSN}
YAML
fi
cat > "$work/registered.yaml" <<'YAML'
secretKeys: [TURNSTILE_SECRET_KEY]
gatewayConfig:
  redis: {addr: "redis:6379"}
  providers:
    local: {type: turnstile, verifyURL: "http://siteverify:8080/turnstile/v0/siteverify", secretEnv: TURNSTILE_SECRET_KEY}
  applications:
    - {id: dev, origins: ["http://localhost:8080"], provider: local, action: submit, audiences: [api-a, api-b]}
  audiences:
    api-a: {singleUse: true}
YAML
cat > "$work/direct.yaml" <<'YAML'
gatewayConfig:
  introspection:
    enabled: true
    tls: {addr: ":8443", certFile: /run/test/tls.crt, keyFile: /run/test/tls.key}
introspection:
  enabled: true
  from: [{podSelector: {matchLabels: {app: backend}}}]
networkPolicy:
  enabled: true
  httpFrom: [{podSelector: {matchLabels: {app: backend}}}]
YAML
cat > "$work/clients.yaml" <<'YAML'
gatewayConfig:
  introspection:
    clients:
      - {id: backend-a, secretFile: /run/test/backend-a, audience: api-a, enabled: true}
      - {id: backend-b, secretFile: /run/test/backend-b, audience: api-b, enabled: true}
YAML
expect=$(docker image inspect "$image" --format '{{.Id}}')
verify_runtime_image() {
  local pods node used digest info
  pods=$(kube get pod -l app.kubernetes.io/instance=gateway -o json |
    jq -er '.items[] | [.spec.nodeName, .status.containerStatuses[0].imageID] | @tsv')
  test -n "$pods"
  while read -r node used; do
    digest=${used##*@}
    digest=${digest##*://}
    [[ $digest =~ ^sha256:[a-f0-9]{64}$ ]]
    info=$(docker exec "$node" crictl inspecti "$image")
    # Containerd can report an import OCI index rather than the config digest.
    # CRI must associate that digest and the tested config ID with the deployed tag.
    if ! jq -e --arg expected "$expect" --arg used "$digest" '
      .status.id == $expected and (
        .status.id == $used or any(.status.repoDigests[]?; endswith("@" + $used))
      )
    ' <<<"$info" >/dev/null; then
      printf '%s\n' "Runtime image $used is not associated with tested config $expect on $node" >&2
      return 1
    fi
  done <<<"$pods"
}

verify_standby() {
  kube rollout status deployment/attestation-gateway --timeout=120s
  verify_runtime_image
  kube exec -i backend -- python - standby < scripts/e2e-kind-client.py
}

# The test pod gets just the fixture credentials needed for verification.
for file in tls.crt backend-a backend-b; do kube exec -i backend -- sh -c "cat > /tmp/$file" < "$work/$file"; done
helm upgrade --install gateway deploy/chart -n attestation-e2e -f "$work/values.yaml" -f "$work/direct.yaml" --wait --timeout 180s
verify_standby

helm upgrade gateway deploy/chart -n attestation-e2e --reset-values -f "$work/values.yaml" -f "$work/registered.yaml" --wait --timeout 180s
kube rollout status deployment/attestation-gateway --timeout=120s
verify_runtime_image

kube exec -i backend -- python - <<'PY'
import json, urllib.request, urllib.error
base = "http://attestation-gateway/attestation/api/v1"
req = urllib.request.Request(base + "/exchange",
    data=json.dumps({"appId":"dev", "audience":"api-a", "proof":"stage-disabled"}).encode(),
    headers={"Origin":"http://localhost:8080", "Content-Type":"application/json"})
token = json.load(urllib.request.urlopen(req))["token"]
req = urllib.request.Request(base + "/verify/api-a", headers={"X-Attestation-Token": token})
assert urllib.request.urlopen(req).status == 204
try:
    urllib.request.urlopen(base + "/introspect")
except urllib.error.HTTPError as error:
    assert error.code == 404
else:
    raise AssertionError("introspection was present on the HTTP listener")
PY
test -z "$(kube get service attestation-gateway -o jsonpath='{.spec.ports[?(@.name=="introspection")].port}')"
old_pods=$(kube get pod -l app.kubernetes.io/instance=gateway -o name)
helm upgrade gateway deploy/chart -n attestation-e2e --reset-values -f "$work/values.yaml" -f "$work/registered.yaml" -f "$work/direct.yaml" -f "$work/clients.yaml" --wait --timeout 180s
kube rollout status deployment/attestation-gateway --timeout=120s
while read -r pod; do
  if kube get "$pod" --ignore-not-found -o name | grep -q .; then
    kube wait --for=delete "$pod" --timeout=120s
  fi
done <<<"$old_pods"
verify_runtime_image
# Wait for service and policy convergence after the rollout without sending a token.
kube exec -i backend -- python - <<'PYTHON'
import ssl
import time
import urllib.error
import urllib.request

tls = ssl.create_default_context(cafile="/tmp/tls.crt")
deadline = time.monotonic() + 60
successes = 0
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen("http://attestation-gateway/readyz", timeout=2) as response:
            assert response.status == 200
        try:
            urllib.request.urlopen("https://attestation-gateway:8443/attestation/api/v1/introspect", context=tls, timeout=2)
        except urllib.error.HTTPError as response:
            assert response.code == 405
        successes += 1
        if successes == 5:
            break
    except (OSError, AssertionError):
        successes = 0
    time.sleep(1)
else:
    raise RuntimeError("Gateway services did not converge after the Helm upgrade")
PYTHON
if ! kube exec -i backend -- python - < scripts/e2e-kind-client.py; then
  kube get pod,service,endpointslice
  kube logs deployment/attestation-gateway --tail=24
  exit 1
fi

helm upgrade gateway deploy/chart -n attestation-e2e --reset-values -f "$work/values.yaml" -f "$work/direct.yaml" --wait --timeout 180s
verify_standby
