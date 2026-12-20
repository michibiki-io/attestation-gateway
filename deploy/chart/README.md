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

To enable RFC 7662, set `gatewayConfig.introspection` with `enabled: true`, `tls` (`addr`, `certFile`, `keyFile`), and one or more `clients` (`id`, `secretFile`, `audience`, `enabled`). Mount those files read-only. Set `introspection.enabled`, choose the matching port, enable `networkPolicy.enabled`, and set `introspection.from` and `networkPolicy.httpFrom` to the respective allowed sources. Use a network plugin that enforces NetworkPolicy. The Backend uses the CA from its trust store and Basic credentials from a dedicated secret.

Enable `config.ADMIN_DASHBOARD_ENABLED` only with a dedicated proxy and a matching `config.ADMIN_PROXY_CIDRS`. In header mode supply `config.ADMIN_USER_HEADER` if it differs from `X-Forwarded-User`. Configure new volumes for SQLite and use PostgreSQL/MariaDB for multi-Pod shared audit storage. When using an existing key Secret, update the rollout annotation after changing keys so every Pod reloads.

## 日本語

環境変数だけで設定する構成と、ConfigMap に YAML をマウントする構成に対応します。秘密鍵や資格情報は Secret として分けます。単回利用にした audience は Redis を共有し、通常モードでは Redis は不要です。Introspection を公開 Ingress に追加せず、Backend が到達できる内部 TLS ポートだけを有効にします。
