# Release and production deployment

The release workflow builds native amd64 and arm64 images and exercises the final non-root Debian Trixie containers before saving the images per architecture. Each integration job loads the matching artifact into kind and tests Helm. The publish job checks images against the recorded checksums and configuration digests before promoting a multi-platform index. The GitHub Release attaches the published `attestation-image.json`; deploy its digest, never a mutable tag.

Protect both GitHub deployment environments. Only the deployment workflow identity should be authorized to apply production resources. Set the following in each environment:

- `ATTESTATION_CLUSTER`: UID of the target's `kube-system` namespace.
- `ATTESTATION_NAMESPACE`: target namespace.
- `ATTESTATION_REGISTRY`: trusted JSON with `targets` entries containing `cluster`, `namespace`, and `environment`. Backends using direct verification record their audience and explicit CORS list in the `directAudiences` object.
- `ATTESTATION_MIDDLEWARE`: Traefik Middleware and IngressRoute resources for the corresponding protected APIs. Every IngressRoute in this input is a protected API route. Set the annotation `attestation-gateway.io/audience` on each with its configured audience and refer to the actual Middleware chain from each rule. Use `attestation-gateway.io/verification: introspection` for a backend that performs direct verification. Its route still needs attached CORS, and the audience must appear in `directAudiences`.
- `ATTESTATION_KUBECONFIG` and `ATTESTATION_HELM_VALUES`: environment secrets for the deployment connection and values. Keep app credentials in mounted Kubernetes Secrets.

Run the staging deployment first. Use actual Turnstile widgets at two owned HTTPS sites registered in the widget. Keep the expected policy fixed to site A and the configured action. Each test uses fresh evidence. Record the status and audit outcomes for the accepted case, a site mismatch, and an action mismatch. Store the protected record as production environment variable `ATTESTATION_STAGING`.

```json
{
  "digest": "sha256:IMAGE_INDEX_DIGEST",
  "environment": "staging",
  "operator": "release operator",
  "time": "2026-12-20T12:00:00Z",
  "outcome": "passed",
  "cases": {
    "valid": {"status": 200, "code": null, "issued": true, "provider": "success", "issue": "success"},
    "hostname": {"status": 403, "code": "PROOF_INVALID", "issued": false, "provider": "denied", "issue": "denied"},
    "action": {"status": 403, "code": "PROOF_INVALID", "issued": false, "provider": "denied", "issue": "denied"}
  }
}
```

The deployment workflow compares the published image, the protected target registration, the final Helm output, and production staging evidence before dry-running and applying the exact rendered manifest. Close affected public API routes before changing their Origin or single-use policy. Reopen them after Gateway rollout and Traefik configuration have been tested together.

## 日本語

公開したイメージを digest でステージングへ配備し、実ウィジェットで成功、hostname 不一致、action 不一致を検証します。その結果を同じ digest にひも付けて保護された環境変数に記録します。本番ではこの記録と配備先を照合し、条件を満たす最終マニフェストだけを適用します。
