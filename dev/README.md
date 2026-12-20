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
