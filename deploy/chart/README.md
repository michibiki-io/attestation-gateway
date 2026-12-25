# Deploy Attestation Gateway

Keep signing keys, Turnstile secrets, TLS keys, Client credentials and database DSNs in Kubernetes Secrets. For the environment-only sample, create a Secret with keys `TURNSTILE_SECRET_KEY` and `ATTESTATION_PRIVATE_KEY_B64`; set `existingSecret` to its name. Supply the site and issuer in `config`.

For multiple applications use a mounted `gatewayConfig` map:

```yaml
existingSecret: gateway-env
secretKeys: [TURNSTILE_SECRET_KEY]
config:
  ATTESTATION_ENV: production
gatewayConfig:
  version: 1
  token:
    issuer: https://attest.example.com
    activeKid: key-01
    privateKeyFile: /run/attestation/signing.pem
  providers:
    cloudflare:
      type: turnstile
      secretEnv: TURNSTILE_SECRET_KEY
  applications:
    - id: corporate
      origins: [https://www.example.com]
      provider: cloudflare
      action: submit
      audiences: [api-a, api-b]
  audiences:
    api-a: {singleUse: true}
  redis:
    addr: redis.example.internal:6379
    tlsEnabled: true
extraVolumes:
  - name: signing
    secret: {secretName: gateway-signing}
extraVolumeMounts:
  - {name: signing, mountPath: /run/attestation, readOnly: true}
```

Assign distinct hosts to sites that cannot trust each other. Synchronize each audience's set of allowed Origins to the corresponding Traefik chain. The default public Ingress only permits the exact exchange path and never exposes the verify or admin endpoints.

To enable RFC 7662, set `gatewayConfig.introspection` with `enabled: true` and `tls` (`addr`, `certFile`, `keyFile`). With registrations present, configure one or more `clients` (`id`, `secretFile`, `audience`, `enabled`), including at least one enabled client. Mount those files read-only. Set `introspection.enabled`, choose the matching port, enable `networkPolicy.enabled`, and set `introspection.from` and `networkPolicy.httpFrom` to the respective allowed sources. Use a network plugin that enforces NetworkPolicy. The Backend uses the CA from its trust store and Basic credentials from a dedicated secret.

Enable `config.ADMIN_DASHBOARD_ENABLED` only with a dedicated proxy and a matching `config.ADMIN_PROXY_CIDRS`. In header mode supply `config.ADMIN_USER_HEADER` if it differs from `X-Forwarded-User`. Configure new volumes for SQLite and use PostgreSQL/MariaDB for multi-Pod shared audit storage. When using an existing key Secret, update the rollout annotation after changing keys so every Pod reloads.

## Start with no registrations

Set `gatewayConfig.allowEmptyRegistrations: true` to permit standby. The default is `false`. Standby requires zero applications, audience overrides, and introspection clients. You can omit those collections or supply `applications: []`, `audiences: {}`, and `introspection.clients: []` when introspection is enabled. Once a registration is present, the Gateway applies its regular policy and credential validation.

Standby validates any supplied Turnstile provider definitions without reading their secrets or building the adapters. Omit Turnstile Secret references from the Pod until registration so Kubernetes can start it. The Gateway skips Redis validation and connections when there are no finite audiences or challenge profiles. Signing keys, the audit DB, and the TLS key pair for enabled introspection are required at startup in both modes.

Save the following as `standby.yaml` for a release in namespace `gateway-system`. Before installing, provision the signing Secret, the shared PostgreSQL connection Secret with key `AUDIT_DSN`, and a cert-manager Certificate with `secretName: gateway-introspection-tls`. Give the certificate a DNS SAN for the name used by the Backend, such as `attestation-gateway.gateway-system.svc.cluster.local` when the cluster uses `cluster.local`. Configure the Backend to trust the issuing CA. The selectors allow only the labeled Backend and ingress-controller Pods in the named namespaces. Set the names and labels to match your cluster.

The listener loads its certificate at startup. After cert-manager renews the Secret, roll the Deployment before the previous certificate expires.

```yaml
fullnameOverride: attestation-gateway
replicaCount: 2
persistence: {enabled: false}
existingSecret: gateway-audit
secretKeys: [AUDIT_DSN]
config:
  AUDIT_DRIVER: postgres
gatewayConfig:
  version: 1
  allowEmptyRegistrations: true
  token:
    issuer: https://attest.example.com
    activeKid: key-01
    privateKeyFile: /run/gateway/signing/signing.pem
  applications: []
  audiences: {}
  introspection:
    enabled: true
    tls:
      addr: ":8443"
      certFile: /run/gateway/tls/tls.crt
      keyFile: /run/gateway/tls/tls.key
    clients: []
introspection:
  enabled: true
  port: 8443
  from:
    - namespaceSelector:
        matchLabels: {kubernetes.io/metadata.name: apps}
      podSelector:
        matchLabels: {app: backend}
networkPolicy:
  enabled: true
  httpFrom:
    - namespaceSelector:
        matchLabels: {kubernetes.io/metadata.name: ingress-system}
      podSelector:
        matchLabels: {app: traefik}
extraVolumes:
  - name: signing
    secret: {secretName: gateway-signing}
  - name: introspection-tls
    secret: {secretName: gateway-introspection-tls}
extraVolumeMounts:
  - {name: signing, mountPath: /run/gateway/signing, readOnly: true}
  - {name: introspection-tls, mountPath: /run/gateway/tls, readOnly: true}
```

For the first registration, create `gateway-first-consumer` in the Gateway namespace with the keys `turnstile`, `backend-a`, and `redis-password`. Use a dedicated 32-byte random secret encoded as unpadded base64url for `backend-a`. Provision shared Redis with TLS for this single-use audience and deliver the Backend credential to the Backend through its own Secret. Save the following overlay as `first-registration.yaml`. The overlay replaces the volume and mount lists, so it includes the signing and TLS mounts.

```yaml
gatewayConfig:
  providers:
    cloudflare:
      type: turnstile
      secretFile: /run/gateway/consumer/turnstile
  applications:
    - id: corporate
      origins: [https://www.example.com]
      provider: cloudflare
      audiences: [api-a]
  audiences:
    api-a: {singleUse: true}
  redis:
    addr: redis.apps.svc.cluster.local:6379
    tlsEnabled: true
    passwordEnv: REDIS_PASSWORD
  introspection:
    clients:
      - id: backend-a
        enabled: true
        audience: api-a
        secretFile: /run/gateway/consumer/backend-a
extraEnv:
  - name: REDIS_PASSWORD
    valueFrom:
      secretKeyRef: {name: gateway-first-consumer, key: redis-password}
extraVolumes:
  - name: signing
    secret: {secretName: gateway-signing}
  - name: introspection-tls
    secret: {secretName: gateway-introspection-tls}
  - name: consumer
    secret: {secretName: gateway-first-consumer}
extraVolumeMounts:
  - {name: signing, mountPath: /run/gateway/signing, readOnly: true}
  - {name: introspection-tls, mountPath: /run/gateway/tls, readOnly: true}
  - {name: consumer, mountPath: /run/gateway/consumer, readOnly: true}
```

```sh
helm upgrade --install gateway ./deploy/chart -n gateway-system --create-namespace -f standby.yaml --wait
helm upgrade gateway ./deploy/chart -n gateway-system --reset-values -f standby.yaml -f first-registration.yaml --wait
helm upgrade gateway ./deploy/chart -n gateway-system --reset-values -f standby.yaml --wait
```

The last command returns the Gateway to standby. Remove the corresponding protected API routes and any `directAudiences` entries when using the standard deployment verifier. The examples disable the chart's SQLite PVC so the Deployment uses rolling updates with the shared audit DB. Helm rolls the Pods when the rendered Gateway ConfigMap changes. If another controller updates the configuration, roll the Deployment after the update. Pods serve their startup configuration until replaced, so wait for rollout completion before checking the final state or removing credentials still used by old Pods.

| Request | Standby response | Active response |
| --- | --- | --- |
| `GET /healthz` | HTTP 200, `{"status":"ok"}` | HTTP 200, `{"status":"ok"}` |
| `GET /readyz` | HTTP 200, `{"status":"ready","mode":"standby"}` after initialization | HTTP 200, `{"status":"ready","mode":"active"}`. When all audiences are single-use and Redis is unavailable, HTTP 503 with `{"status":"unavailable","mode":"active"}` |
| `POST /attestation/api/v1/exchange` | HTTP 403, `ORIGIN_DENIED` | Policy and proof must pass to receive a JWT |
| `GET /attestation/api/v1/verify/{audience}` | HTTP 404, `AUDIENCE_NOT_FOUND` for a valid audience ID | A valid, permitted token receives HTTP 204 |
| `POST /attestation/api/v1/introspect` on the internal HTTPS port | HTTP 401, `{"error":"invalid_client"}` for requests within the rate limit | Valid Basic credentials can receive HTTP 200. A consumed single-use token returns `{"active":false}` on every replica |

## 日本語

環境変数だけで設定する構成と、ConfigMap に YAML をマウントする構成に対応します。秘密鍵や資格情報は Secret として分けます。単回利用にした audience は Redis を共有し、Profile 未登録の無制限構成では Redis は不要です。Introspection を公開 Ingress に追加せず、Backend が到達できる内部 TLS ポートだけを有効にします。

`gatewayConfig.allowEmptyRegistrations: true` を指定すると、アプリ、audience、introspection クライアントがすべて空のときに待機できます。`/readyz` は初期化完了後に `mode: standby` を返します。上の values 例では、共有 PostgreSQL に監査ログを保存し、利用登録を追加・削除するたびにローリング更新します。待機中も署名鍵、監査 DB、有効な introspection 用 TLS 証明書が必要です。Turnstile の資格情報と単回利用向け Redis は最初の利用登録と合わせて設定します。

## Cookie profiles / Cookie の設定

Start with [cookie-values.yaml](../examples/cookie-values.yaml). Replace the ingress CIDR and NetworkPolicy peer together. Keep ClusterIP and disable chart Ingress. Use the [exact route bindings and recovery procedure](../../docs/cookie-mode.md). Keep the existing TLS introspection port and selectors separate. Profiles require Redis even for unlimited issuance. All-finite readiness returns 503 during a Redis outage. With any unlimited audience and profiles it returns 200 degraded.

[設定例](../examples/cookie-values.yaml)の CIDR と NetworkPolicy の許可元を実際の Ingress に合わせます。
ClusterIP を使い、チャートの Ingress を無効にして、公開経路を個別に登録します。
Profile の登録には Redis が必要です。
Redis 障害時にすべての Audience が有限なら readiness は 503 を返し、無制限の Audience があれば 200 と `degraded` を返します。
