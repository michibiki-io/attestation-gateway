<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/attestation-gateway-dark.svg">
    <img src="docs/images/attestation-gateway-logo.svg" alt="Attestation Gateway" width="420">
  </picture>
</p>

# Attestation Gateway

## Table of Contents / 目次

- [English](#english)
  - [Overview](#overview)
  - [Quick start](#quick-start)
  - [Configuration](#configuration)
  - [API](#api)
  - [Firebase App Check](#firebase-app-check)
  - [Management and releases](#management-and-releases)
- [日本語](#日本語)
  - [概要](#概要)
  - [クイックスタート](#クイックスタート)
  - [設定](#設定)
  - [API の使い方](#api-の使い方)
  - [Firebase App Check 連携](#firebase-app-check-連携)
  - [管理とリリース](#管理とリリース)

## English

### Overview

Attestation Gateway exchanges verified Cloudflare Turnstile evidence for a short-lived, audience-bound JWT. It protects public APIs through Traefik ForwardAuth or through an internal RFC 7662 Token Introspection endpoint called by the backend.

### Quick start

With Docker, Compose, OpenSSL, curl and jq installed:

```sh
./dev/check.sh
```

Open [the local development page](http://localhost:8080) to verify the first request succeeds and reuse of a single-use JWT is rejected. This environment uses a mock Siteverify service and real Redis. The environment-only default is a reusable Bearer JWT and requires no Redis or Google credentials. See [deployment and testing](dev/README.md) for the reusable and Kubernetes configurations.

### Configuration

For new forms, see [Cookie Mode and recovery](docs/cookie-mode.md) and [v2 values](deploy/examples/cookie-values.yaml). When existing API calls already send cookies to the same HTTPS origin, the Gateway can challenge the initial navigation and authorize those calls without site code changes. Expired or exhausted rights return JSON 401. The Gateway never automatically challenges or resends an asynchronous request. Profiles require Redis for issuance, including unlimited Bearer Exchange.

See [.env.example](.env.example) for a single site and [the Helm guide](deploy/chart/README.md) for multiple sites, signing-key mounts, Redis, and optional TLS/Client credentials. Generate an Ed25519 PKCS#8 signing key and share the same key ring with every replica in the environment. Mount secrets read-only or inject them from a Secret store. Use distinct issuers and replay-store namespaces for distinct environments.

Set `ATTESTATION_TOKEN_TTL` (default 30 minutes) and `ATTESTATION_SINGLE_USE_TTL` (default 2 minutes) between 1 minute and 1 hour. In v1 YAML, `audiences.<id>.singleUse` overrides the global default. Rotate signing keys by loading the new public key on every replica before switching signing, then retain the old key for 1 hour and 30 seconds after its last issuance.

### API

- Exchange: `POST {subpath}/api/v1/exchange` with the configured browser Origin and JSON `{"appId":"corporate","audience":"api-a","proof":"TURNSTILE_RESPONSE"}`. The response contains `token`, `expireTimeMillis`, and `singleUse`. The server determines the mode.
- ForwardAuth: `GET {subpath}/api/v1/verify/{audience}` using `X-Attestation-Token` by default. An allowed request returns 204 with the verified app ID. Configure a fixed audience per Traefik route. See [the local Traefik example](dev/traefik/dynamic.yml).
- [Introspection](docs/introspection.md): use `POST {subpath}/api/v1/introspect` over a dedicated internal HTTPS listener. Set one expected audience per backend Client. An inactive token returns `{"active":false}`, and a Redis failure yields HTTP 503.
- Probes: `/healthz` and `/readyz`. Readiness reports `mode: standby` or `mode: active`. An all-single-use deployment becomes unready when Redis is unavailable. Unlimited verification does not require Redis. With profiles and any unlimited audience, a Redis outage reports HTTP 200 degraded. See the [Helm standby example](deploy/chart/README.md#start-with-no-registrations) to deploy before registering applications.

A request that exceeds the Gateway processing deadline returns HTTP 504 with `REQUEST_TIMEOUT` (the introspection error body uses `server_error`).

Use one verification path per backend route. Both verification paths consume the same Redis record for a single-use JWT. Do not retry or cache verification. After a timeout, obtain a fresh proof and JWT when retrying a request is appropriate. Enforce backend idempotency independently.

Use the [TypeScript client](frontend/src/attestation-client.ts) with a callback that obtains a new Turnstile proof. `getToken` caches reusable tokens in memory only and `getSingleUseToken` requests a fresh JWT every time. Forward relevant response statuses with `onResponse`; a 401 clears the cached token for that audience.

### Firebase App Check

A YAML application can opt into an additional Firebase token by setting `firebaseAppCheck` with `projectId`, `appId`, and `serviceAccountFile` (absolute path). The optional `ttl` defaults to 30 minutes and supports 30 minutes through 7 days. The Gateway uses the combined exchange's configured audience mode to set Firebase's limited-use flag and includes `firebaseAppCheck.token` and `firebaseAppCheck.expireTimeMillis` alongside the internal JWT. Firebase-dependent exchanges fail if that adapter is unavailable. ForwardAuth and Introspection continue to use the internal JWT.

### Management and releases

Management is disabled by default. Enable it behind a dedicated authenticated management proxy, configure its CIDR using `ADMIN_PROXY_CIDRS`, and keep its CIDR separate from the public proxy CIDRs. The dashboard and its two read-only audit APIs are served under `{subpath}/admin/`. Configure new audit storage with SQLite, PostgreSQL, or MariaDB.

Native amd64 and arm64 release jobs build and verify the same final Debian Trixie artifacts that are promoted to GHCR. See [deployment and staging](docs/deployment.md) for the protected deployment registry and digest-bound real Turnstile acceptance record.

This release changes the previous API, JWT, configuration and audit schema. Prepare a fresh audit database and update exchange, CORS, protected routes and the frontend together.

## 日本語

### 概要

Attestation Gateway は、Cloudflare Turnstile で検証した証拠から、対象 API 専用の短期 JWT を発行します。
公開 API は Traefik ForwardAuth または Backend が呼び出す内部 RFC 7662 Token Introspection で保護できます。

### クイックスタート

Docker、Compose、OpenSSL、curl、jq を用意し、リポジトリのルートで次を実行します。

```sh
./dev/check.sh
```

[ローカルの開発ページ](http://localhost:8080) を開き、単回 JWT の初回提示が成功し、同じ JWT の再提示が拒否されることを確認できます。
この環境は模擬 Siteverify と実 Redis を使います。
環境変数だけで設定した既定の通常モードでは JWT を再利用でき、Redis と Google の資格情報は不要です。
通常モードと Kubernetes の検証方法は [開発・検証ガイド](dev/README.md) を参照してください。

### 設定

新規フォームには [Cookie モード](docs/cookie-mode.md)と [v2 設定例](deploy/examples/cookie-values.yaml)を参照してください。
既存の API 呼び出しが同一 HTTPS Origin に Cookie を送る構成なら、静的サイトを変更せずに初回の文書表示と API を保護できます。
期限切れや残数不足の非同期リクエストには 401 を返し、Challenge の自動起動や再送は行いません。
Profile 登録後は無制限の Bearer 発行にも Redis が必要です。

単一サイトの構成は [.env.example](.env.example)、複数サイト、署名鍵のマウント、Redis、任意の TLS と Client 資格情報は [Helm ガイド](deploy/chart/README.md) を参照してください。
Ed25519 の PKCS#8 署名鍵を生成し、同じ環境の全レプリカで鍵セットを共有します。
秘密情報は読み取り専用でマウントするか、Secret ストアから注入します。
環境ごとに issuer と Redis キーの接頭辞を分けます。

`ATTESTATION_TOKEN_TTL` の既定値は30分、`ATTESTATION_SINGLE_USE_TTL` は2分です。
どちらも1分〜1時間で設定できます。
v1 YAML の `audiences.<id>.singleUse` は全体の既定値より優先します。
鍵を更新するときは、新しい公開鍵をすべてのレプリカに配布してから署名鍵を切り替えます。
旧公開鍵は、その鍵で最後に発行してから1時間30秒保持します。

### API の使い方

- 交換は `POST {subpath}/api/v1/exchange` に、登録済みのブラウザ Origin と JSON `{"appId":"corporate","audience":"api-a","proof":"TURNSTILE_RESPONSE"}` を送ります。応答は `token`、`expireTimeMillis`、`singleUse` です。利用モードはサーバー側で決定します。
- ForwardAuth は `GET {subpath}/api/v1/verify/{audience}` に、既定で `X-Attestation-Token` ヘッダーを送ります。許可時は検証済みのアプリ ID と HTTP 204 が返ります。Traefik のルートごとに audience を固定します。[ローカルの Traefik 設定例](dev/traefik/dynamic.yml)を参照してください。
- [Introspection](docs/introspection.md) は専用の内部 HTTPS リスナーで `POST {subpath}/api/v1/introspect` を受け付けます。Backend の Client ごとに期待 audience を1つ設定します。無効なトークンには `{"active":false}`、Redis 障害時には HTTP 503 が返ります。
- プローブは `/healthz` と `/readyz` です。readiness は `mode: standby` または `mode: active` を返します。全 audience が単回利用の構成では、Redis 不通時に readiness が失敗します。無制限の認可は Redis に依存しません。Profile と無制限の Audience がある場合、Redis 障害時は HTTP 200 と `degraded` を返します。利用登録前の配備には [Helm の待機モード設定例](deploy/chart/README.md#start-with-no-registrations)を参照してください。

Gateway 全体の処理期限を超えると HTTP 504 を返します。交換と ForwardAuth のエラーコードは `REQUEST_TIMEOUT`、Introspection のエラー本文では `server_error` です。

保護 API のルートごとに検証方法を1つ選びます。
両経路は単回 JWT に対して同じ Redis レコードを消費します。
検証結果をキャッシュしたり、検証を自動再試行したりしないでください。
タイムアウト後に要求を送信し直す場合は、新しい証拠と JWT を取得します。
Backend の業務処理の冪等性は、検証と独立して管理します。

[TypeScript クライアント](frontend/src/attestation-client.ts) には、新しい Turnstile 証拠を取得するコールバックを渡します。
`getToken` は通常 JWT をメモリにだけキャッシュし、`getSingleUseToken` は毎回新しい JWT を取得します。
Backend の応答ステータスを `onResponse` に渡すと、HTTP 401 のとき該当 audience のキャッシュを破棄します。

### Firebase App Check 連携

YAML のアプリ設定に `firebaseAppCheck` を追加し、`projectId`、`appId`、サービスアカウントファイルへの絶対パス `serviceAccountFile` を指定すると、Firebase トークンを追加発行できます。
任意の `ttl` の既定値は30分で、30分〜7日を設定できます。
Gateway は audience の利用モードから Firebase の単回利用フラグを決め、内部 JWT とともに `firebaseAppCheck.token` と `firebaseAppCheck.expireTimeMillis` を返します。
Firebase に接続できない場合は、その設定を有効にしたアプリの交換が失敗します。
ForwardAuth と Introspection は引き続き内部 JWT を使います。

### 管理とリリース

管理機能は既定で無効です。
有効にする場合は専用の認証プロキシを用意し、`ADMIN_PROXY_CIDRS` を公開用プロキシの CIDR と分離します。
管理画面と読み取り専用の監査 API は `{subpath}/admin/` の配下で提供します。
監査には新しい専用の SQLite、PostgreSQL、MariaDB のいずれかを使います。

amd64 と arm64 のネイティブ配布ジョブは、Debian Trixie の最終イメージを検証し、同じ成果物を GHCR に公開します。
保護された配備先台帳と、公開 digest に対応する実 Turnstile の受け入れ記録は [配備・ステージングガイド](docs/deployment.md) を参照してください。

旧 API、JWT、設定、監査スキーマからの切り替えは破壊的変更です。
新設定と空の監査 DB を用意し、交換、CORS、保護 API の経路とフロントエンドを一括で更新します。
