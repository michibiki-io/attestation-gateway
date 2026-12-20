# Backend token introspection

Attestation Gateway implements the POST form and JSON response described by [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html). A backend uses [client_secret_basic](https://www.rfc-editor.org/rfc/rfc6749.html#section-2.3.1) over the dedicated TLS listener. Never use the backend credential in the browser. The client configuration fixes the audience.

Configure the listener and each Client in YAML. Enable its internal Service port and allow only the authorized backend source in the NetworkPolicy. Use TLS 1.2 or newer, validate the hostname and certificate, and trust only the appropriate CA. If an internal proxy terminates TLS, use verified TLS again to the Gateway listener.

For example, run curl on the backend host. The netrc file has mode 0600 and contains the backend ID and only its own secret. Provide a fresh JWT on stdin without a trailing newline.

```sh
curl -q --proto '=https' --tlsv1.2 --cacert /run/secrets/ca.crt \
  --basic --netrc-file /run/secrets/introspection.netrc --max-time 5 --retry 0 \
  --data-urlencode token@- --data token_type_hint=access_token \
  https://attestation-gateway:8443/attestation/api/v1/introspect
```

The backend permits work only after an HTTPS HTTP 200 response with `active: true`, a matching `aud` and `iss`, and any applicable app authorization based on `sub`. Reject malformed or unavailable responses. An active response contains `active`, `sub`, `aud`, `iss`, `iat`, `exp`, `token_type` (Bearer), and `single_use`. An inactive HTTP 200 has only `"active":false`. HTTP 401 means the backend credential was rejected; HTTP 503 means the single-use store was unavailable or the command outcome was uncertain.

A minimal Go call, using Go's system trust store for the internal CA:

```go
func introspect(ctx context.Context, endpoint, id, secret, token, audience, issuer string) (string, error) {
    values := url.Values{"token": {token}}
    req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(values.Encode()))
    if err != nil { return "", err }
    req.SetBasicAuth(id, secret)
    req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
    client := &http.Client{
        Timeout: 5 * time.Second,
        CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
        Transport: &http.Transport{
            DisableKeepAlives: true,
            TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
        },
    }
    resp, err := client.Do(req)
    if err != nil { return "", errors.New("introspection unavailable") }
    defer resp.Body.Close()
    if resp.StatusCode != http.StatusOK { return "", errors.New("introspection rejected the request") }
    var result struct { Active bool; Sub, Aud, Iss string; Exp int64 }
    body, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
    if err != nil || len(body) > 4096 || json.Unmarshal(body, &result) != nil ||
        !result.Active || result.Aud != audience || result.Iss != issuer ||
        result.Sub == "" || result.Exp <= time.Now().Unix() {
        return "", errors.New("inactive or invalid attestation")
    }
    return result.Sub, nil
}
```

The caller pins the HTTPS endpoint and applies its application authorization after receiving the verified subject. Required standard imports are `context`, `crypto/tls`, `encoding/json`, `errors`, `io`, `net/http`, `net/url`, `strings`, and `time`.

## 日本語

Backend 間の HTTPS で実行し、認証した Client に設定されたひとつの audience を使います。通常 JWT は期限と許可設定が有効な限り再利用できます。単回 JWT は RFC 7662 に対する Gateway 固有の拡張として、Introspection が `active: true` を返す際に消費されます。ForwardAuth も同じ消費記録を使うため、API ルートごとにどちらかの方式を選びます。

検証結果はキャッシュせず、タイムアウト後も同じ JWT を自動再試行しません。処理を再実行する際は新しい証拠と JWT を取得します。Redis 障害や結果不明では 503 を返し、Backend は業務処理を止めます。
