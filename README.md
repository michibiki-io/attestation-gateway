# Attestation Gateway

Attestation Gateway exchanges verified Cloudflare Turnstile evidence for a short-lived, audience-bound JWT. It protects public APIs through Traefik ForwardAuth or through an internal RFC 7662 Token Introspection endpoint called by the backend.

## Quick start

With Docker, Compose, OpenSSL, curl and jq installed:

```sh
./dev/check.sh
```

Open [the local development page](http://localhost:8080) to verify the first request succeeds and reuse of a single-use JWT is rejected. This environment uses a mock Siteverify service and real Redis. The product default is a reusable JWT and requires no Redis or Google credentials. See [deployment and testing](dev/README.md) for the reusable and Kubernetes configurations.

## Configure

See [.env.example](.env.example) for a single site and [the Helm guide](deploy/chart/README.md) for multiple sites, signing-key mounts, Redis, and optional TLS/Client credentials. Generate an Ed25519 PKCS#8 signing key and share the same key ring with every replica in the environment. Mount secrets read-only or inject them from a Secret store. Use distinct issuers and replay-store namespaces for distinct environments.

Set `ATTESTATION_TOKEN_TTL` (default 30 minutes) and `ATTESTATION_SINGLE_USE_TTL` (default 2 minutes) between 1 minute and 1 hour. In YAML, `audiences.<id>.singleUse` overrides the global default. Rotate signing keys by loading the new public key on every replica before switching signing, then retain the old key for 1 hour and 30 seconds after its last issuance.

### API

- Exchange: `POST {subpath}/api/v1/exchange` with the configured browser Origin and JSON `{"appId":"corporate","audience":"api-a","proof":"TURNSTILE_RESPONSE"}`. The response contains `token`, `expireTimeMillis`, and `singleUse`. The server determines the mode.
- ForwardAuth: `GET {subpath}/api/v1/verify/{audience}` using `X-Attestation-Token` by default. An allowed request returns 204 with the verified app ID. Configure a fixed audience per Traefik route. See [the local Traefik example](dev/traefik/dynamic.yml).
- [Introspection](docs/introspection.md): use `POST {subpath}/api/v1/introspect` over a dedicated internal HTTPS listener. Set one expected audience per backend Client. An inactive token returns `{"active":false}`, and a Redis failure yields HTTP 503.
- Probes: `/healthz` and `/readyz`. An all-single-use deployment becomes unready when Redis is unavailable. Reusable traffic does not require Redis.

Use one verification path per backend route. Both verification paths consume the same Redis record for a single-use JWT. Do not retry or cache verification. After a timeout, obtain a fresh proof and JWT when retrying a request is appropriate. Enforce backend idempotency independently.

Use the [TypeScript client](frontend/src/attestation-client.ts) with a callback that obtains a new Turnstile proof. `getToken` caches reusable tokens in memory only and `getSingleUseToken` requests a fresh JWT every time. Forward relevant response statuses with `onResponse`; a 401 clears the cached token for that audience.

### Firebase App Check

A YAML application can opt into an additional Firebase token by setting `firebaseAppCheck` with `projectId`, `appId`, and `serviceAccountFile` (absolute path). The optional `ttl` defaults to 30 minutes and supports 30 minutes through 7 days. The Gateway uses the combined exchange's configured audience mode to set Firebase's limited-use flag and includes `firebaseAppCheck.token` and `firebaseAppCheck.expireTimeMillis` alongside the internal JWT. Firebase-dependent exchanges fail if that adapter is unavailable. ForwardAuth and Introspection continue to use the internal JWT.

### Management and releases

Management is disabled by default. Enable it behind a dedicated authenticated management proxy, configure its CIDR using `ADMIN_PROXY_CIDRS`, and keep its CIDR separate from the public proxy CIDRs. The dashboard and its two read-only audit APIs are served under `{subpath}/admin/`. Configure new audit storage with SQLite, PostgreSQL, or MariaDB.

Native amd64 and arm64 release jobs build and verify the same final Debian Trixie artifacts that are promoted to GHCR. See [deployment and staging](docs/deployment.md) for the protected deployment registry and digest-bound real Turnstile acceptance record.

## 日本語

許可したサイトの Turnstile 証拠を検証し、対象 API 専用の短期 JWT を発行します。まず `./dev/check.sh` で、模擬 Siteverify と実 Redis を使ったローカル検証を起動できます。製品既定は通常モードで、Redis や Google の資格情報なしで動作します。

- [設定と配備](deploy/chart/README.md) の例に沿って、アプリの Origin と許可 audience、署名鍵、Provider の資格情報を設定します。
- 保護 API ごとに ForwardAuth または [RFC 7662 Introspection](docs/introspection.md) を選びます。単回 JWT は両経路が同じ Redis キーを消費するため、同一要求で二重に検証しないでください。
- Firebase App Check が必要なアプリでは、YAML の `firebaseAppCheck` を明示すると追加トークンが返ります。Gateway の保護に使うのはルートの audience に対応した内部 JWT です。
- 管理画面を有効にする場合は、専用の認証プロキシと許可 CIDR を設定します。監査 DB には新しい専用 DB またはボリュームを用意してください。
- [配備条件](docs/deployment.md) に沿って、公開した digest を指定し、本番切り替え前に同一 digest の実 Turnstile 試験結果を記録します。

旧 API、JWT、設定、監査スキーマからの切り替えは破壊的変更です。新設定と空の監査 DB を用意し、交換、CORS、保護 API の経路とフロントエンドを同じ切り替えに含めます。
