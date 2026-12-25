# Local development and checks

Run `./dev/check.sh` from the repository root. It generates a test key and starts the Compose stack. Open `http://localhost:8080` and choose **Exchange and verify**. Cleanup with `docker compose -f dev/docker-compose.yml down` using the same development environment or the generated-key wrapper.

The mock Provider is isolated on the Compose network. Set `ATTESTATION_SINGLE_USE_ENABLED=false` and remove the Redis service, its dependency, and the `REDIS_*` environment entries in a local Compose copy to confirm the reusable configuration works without Redis.

```sh
go test ./...
ATTESTATION_INTEGRATION_REDIS=127.0.0.1:6379 go test -race ./internal/attestation
scripts/helm-e2e-kind.sh
KIND_E2E_AUDIT_STORAGE=postgres scripts/helm-e2e-kind.sh
KIND_E2E_AUDIT_STORAGE=mariadb scripts/helm-e2e-kind.sh
```

Use a disposable Redis instance for the integration test. The Helm script creates a local kind cluster, uses actual Gateway and Redis containers, and checks the two verification protocols. It deletes the cluster afterward. It accepts `ATTESTATION_PREBUILT=true` and `ATTESTATION_IMAGE` to verify an existing build.

## 日本語

開発用 Compose では単回利用を有効にし、模擬 Siteverify と Redis を使います。通常モードを検証する場合は単回利用を無効にし、Redis のサービスと依存設定も取り除きます。Go の race 試験に実 Redis の接続先を渡すと、両検証経路を100並列で実行できます。

## Cookie acceptance / Cookie の動作確認

Run `dev/cookie/check.sh` with Docker Compose, Go, OpenSSL, curl and Node with Playwright, Chromium and Chromium headless shell installed. Make Playwright resolvable via NODE_PATH when installed separately. The script builds the local binary, uses an isolated project and a random loopback HTTPS port, and removes its containers and volumes. Only Traefik publishes a port. Local test certificates and the simulated widget are for the fixture only.

| Coverage | Check |
| --- | --- |
| Navigation, 303 Location, no-store, bootstrap, same-site and cross-site, explicit completion, disabled JS or cookies, tabs, history, expiry | Chromium in `cookie/browser.cjs` with mock Siteverify |
| Cookie and Bearer on the same browser, mixed credentials, form and fetch rejection, Backend headers, failure without refund, internal route isolation | Same browser through `cookie/routes.yml` and the instrumented form fixture |
| Policy, generation, trust, missing rights, proof race, 100 concurrent requests on two instances, readiness and lost replies | Set `ATTESTATION_INTEGRATION_REDIS` to an isolated Redis host:port and run `go test -race ./...` |
| Bearer unlimited/1 and Cookie unlimited/1/3, including request construction and handler, excluding issuance | With the same Redis variable run `go test ./internal/attestation -run '^$' -bench BenchmarkAuthorization -benchtime=1500x`. RSS samples the Linux process including fixtures. Redis counts client commands. |
| IngressRoute, HTTPRoute bindings and staging evidence | `python3 scripts/release/test_verify_deployment.py` and `helm lint deploy/chart -f deploy/examples/cookie-values.yaml` |
| Release gates | Separately verify native amd64 and arm64 image startup, cluster isolation, recovery drills and [real Turnstile staging](../docs/deployment.md) for the release digest. |

`dev/cookie/check.sh` は隔離した Redis と Traefik を使い、HTTPS で既存形式のフォームを確認します。
模擬 Siteverify による結果は、本番用の実ウィジェット検証には使えません。
