# Same-origin Cookie Mode / 同一 Origin の Cookie モード

## Register a form

Use [these Helm values](../deploy/examples/cookie-values.yaml) or put their `gatewayConfig` contents in `ATTESTATION_CONFIG_FILE` or `ATTESTATION_CONFIG_YAML`. Replace the public application `siteKey`, Origin, action, issuer, Secret reference, Redis address and ingress selectors. Keep the signing key and Turnstile verification secret server-side. Use the existing Secret delivery mechanism for Redis credentials too. Serve the static form and its API paths on the same HTTPS scheme, host and effective port, including in tests. Calls must already send cookies. Cross-origin URLs and `credentials: omit` require application changes.

- Version 2 defaults each assigned audience to `transports: [cookie]` and `maxUses: 1`. Use `unlimited` explicitly. Values 2 through 1000 allow multiple authorizations per challenge for Cookie-only operations. The example keeps validation unlimited and sendmail single-use. With `[bearer]` or `[cookie, bearer]`, choose 1 or unlimited. Legacy `singleUse: true` means 1 and false means unlimited. Both fields must agree.
- Each profile selects one application, registered HTTPS origin, fixed local return path and subset of its Cookie audiences. Use a unique lowercase identifier of up to 63 letters, digits or hyphens starting with a letter or digit. Reserve `assets`. Use simple paths such as `/contact/` or `/forms/contact.html`. No return URL or query is taken from the browser. One application owns each registered origin. Its profiles may share that origin with disjoint audiences. Cookies span ports, so use distinct profile names even across ports and trust all services on the host.
- Set a common positive `cookieConfigGeneration`. The profile `tokenTTL` is absolute, 1 minute to 1 hour, default 60 minutes. Signed tickets last five minutes. Keep profiles small enough for the 3800-byte signed value limit. The browser receives a host-only `__Host-attestation-<profile>` with Secure, HttpOnly, SameSite=Strict, Path=/ and Max-Age bounded by remaining lifetime.
- A document checks only `requiredAvailableAudiences`, an empty list by default. Each entry must be a finite audience of this profile. Missing or invalid credentials or any exhausted required right lead to a 303 to the public challenge. Remaining counts never change on document checks. An exhausted optional right leaves the page accessible. Visit the public challenge explicitly and submit fresh evidence to replace the Cookie. No refresh, automatic API challenge, replay or POST recovery occurs.
- API authorization consumes a use before the Backend runs. Keep input checks on both operations. The Backend owns business authorization, idempotency, rate limits and delivery. Even a timeout or failed delivery spends the use. Reconcile uncertain outcomes before trying again. A challenge establishes neither user identity nor protection against XSS.

## Route contract

Use [Traefik Middleware](../deploy/examples/cookie-middlewares.yaml) with **one** of [IngressRoute](../deploy/examples/cookie-ingressroute.yaml) or [Gateway API HTTPRoute](../deploy/examples/cookie-httproute.yaml). The examples use a forms service on port 80 and the default subpath. The HTTPS listener needs a matching certificate. Restrict both services and Pod access to the intended proxies with NetworkPolicy. Keep the TLS introspection listener restricted to its own clients and admin behind its separate authenticated proxy.

| Public route | Internal decision |
| --- | --- |
| GET /contact/ | GET /attestation/api/v1/authorize/contact returns 204 or a public 303 |
| GET /attestation/challenge/contact | Gateway HTML and pending ticket |
| GET /attestation/challenge/contact/bootstrap.js | Gateway bootstrap for the Turnstile widget |
| POST /attestation/challenge/contact/complete | Gateway validates ticket and evidence, sets Cookie and returns 303 to /contact/ |
| POST /api/v1/validate | GET /attestation/api/v1/verify/validate |
| POST /api/v1/sendmail | GET /attestation/api/v1/verify/sendmail |

Expose only exact challenge routes. Add the existing Exchange POST and CORS preflight only where Bearer is enabled. Keep public metadata, assets, robots, probes and unrelated pages outside these rules. Handle OPTIONS separately without consumption. Do not publish internal routes, use broad rewrites or expose another path to the Backend. Disable retries and authorization caching. Keep no-store on documents and all authorization responses. BFCache or a service worker can restore a page without another document check. Each API request still requires authorization. Crawlers and OGP previews of protected pages may see a challenge or 403.

Set `TRUSTED_PROXY_CIDRS` to the actual ingress peers. Have ingress discard caller-supplied forwarding and verified headers and supply authoritative forwarded HTTPS host, scheme and original method. Preserve the public Host for challenge routes. ForwardAuth must preserve non-2xx responses and Location with `preserveLocationHeader: true`. Validate equivalent behavior independently on other proxies. Forward both Cookie and the configured verification header even on Cookie-only APIs. Strip that header and the full Cookie header before forwarding to the example Backend. If an application needs its own cookies, selectively filter the Gateway cookie or treat that Backend as trusted with the credential. Exclude Cookie, Set-Cookie, token headers, request bodies, evidence and secrets from logs and traces throughout the chain.

Document GET and explicit completion POST require top-level Fetch Metadata (navigate/document). Cross-site navigation may lack the Strict Cookie. Completion and Cookie APIs require same-origin Fetch Metadata and exact Origin, optional only for GET APIs. A selected Cookie plus a verification header is denied, including on dual routes. Browser Bearer callers on dual routes must omit cookies or use a separate origin without that mapping. Other profiles' cookies are ignored. Missing, invalid or exhausted Cookie credentials produce JSON 401, policy violations 403, unavailable state 503 and processing deadlines 504. Never use the non-consuming document result as API authorization.

Challenge GET and completion POST share a one-minute budget per replica. The source limit is `RATE_LIMIT_EXCHANGE`, and the Profile limit is ten times that value.

### Other external authorization proxies

Use the same fixed Profile and Audience bindings, trusted destination and method headers, and credential cleanup with any proxy. Check 204 for authorized requests, a public 303 and Location for document navigation, JSON 401 on an exhausted API, and 503 on unavailable state. Verify Set-Cookie on the public completion response separately from the authorization subrequest. The supplied example exercises Traefik.

- Caddy `forward_auth` can forward non-2xx authorization responses to the browser. Verify that your route forwards Cookie and Fetch Metadata to the check, keeps the public Location, and removes credentials from the protected upstream request. [Caddy forward_auth](https://caddyserver.com/docs/caddyfile/directives/forward_auth)
- NGINX `auth_request` treats authorization subrequest statuses outside 2xx, 401 and 403 as errors. That directive alone cannot pass through the document's 303/Location or API store-unavailable response. [NGINX auth_request](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html)
- Envoy's HTTP `ext_authz` uses HTTP 200 as its authorization success signal, while this Gateway returns 204. The direct HTTP binding requires status translation to be compatible. Also verify denied response header forwarding, especially Location and Cache-Control. [Envoy HTTP external authorization](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/http/ext_authz/v3/ext_authz.proto)

## Migration, recovery and rollback

1. Inventory v1 and environment registrations. Those retain Bearer defaults and existing TTLs. Deploy compatible binaries first. Explicitly represent **every** old audience as Bearer with the previous 1 or unlimited policy before switching to v2. Keep issuer, keys, Redis prefix and legacy pending records unchanged. No record conversion is needed. Use exactly one authorization path per Backend route. ForwardAuth and internal introspection spend the same legacy right.
2. Provision one shared persistent Redis primary with noeviction and TLS. Capacity must cover pending tickets, proof hashes and each live finite right. Read only from the primary. Allow SET NX, GET, GETDEL and EVAL with GET, PTTL and DECR plus client setup and PING. During the transition stop issuance on older replicas and drain outstanding proofs before enabling profiles. Even unlimited Bearer Exchange now claims evidence in the same store. Without profiles, unlimited Bearer deployments need no Redis.
3. Close affected routes while changing policy. Drain or revoke incompatible Bearer grants. Switch one audience at a time, using dual transport where needed. Synchronize policy, keys, issuer, namespace and generation on every replica. Increment generation on policy changes, including quota changes. Test HTTPS routing before reopening. For rollback, close affected routes, stop Cookie issuance, advance generation and drain or revoke old grants before restoring compatible Bearer configuration and clients. Never reuse an earlier generation.
4. Monitor Redis ping results and readiness. With profiles, unavailable Redis blocks all issuance and finite authorization. Existing unlimited authorization still works. Mixed or unlimited policies report HTTP 200 degraded and emit a degraded readiness event. All-finite returns 503. A document with no required rights needs no Redis check. Standby and legacy probe behavior remain unchanged.
5. If restore or failover could roll back consumption, **halt issuance, authorization and store writes across all replicas**. Fence stale primaries and clients. Asynchronous replication can lose writes even with WAIT. Recover the primary, advance generation everywhere, wait out the proof window and all old finite Bearer lifetimes including skew or revoke those tokens on every verifier. Confirm old Cookie and ticket rejection and a consistent configuration before resuming. Stay stopped if this cannot be established. Never recreate missing rights or retry an uncertain consume.

## 導入と復旧

既存フォームが同一 Origin の API に Cookie を送る場合は、静的サイトを変更せずに導入できます。
[設定例](../deploy/examples/cookie-values.yaml)の公開サイトキー、Origin、戻り先、接続先を環境に合わせて変更します。
秘密鍵と検証用シークレットは既存の Secret 管理で渡します。

v2 では各 Audience の既定値が Cookie 専用の1回利用になります。
入力確認には `unlimited`、メール送信には1回を指定します。
Cookie 専用で2～1000回を指定すると、1回の Challenge で複数回の認可を許可します。
Bearer を含む場合は1回または無制限を選びます。
Cookie の有効期間は既定で60分です。

文書の GET は `requiredAvailableAudiences` に指定した有限 Audience の残数だけを確認します。
既定では残数を確認しません。
指定外の権利だけが尽きた場合は、公開 Challenge を開いて新しい証拠を送信します。
期限切れや残数不足の API は 401 を返し、自動で Challenge を開始したり POST を再送したりしません。
認可後に送信が失敗しても利用回数は戻りません。
Backend が入力の再検証、業務上の認可、冪等性、配送を担当します。

公開経路は上表の Host、パス、メソッドに限定し、内部判定と Backend への直接アクセスを制限します。
保護文書はクローラーや OGP 表示に影響する場合があります。
ブラウザーが履歴から画面を復元すると文書判定を通らない場合があるため、API は毎回認可します。

移行時は既存の Bearer 設定と利用上限を v2 に明記し、対象経路を閉じて Audience ごとに切り替えます。
同じ経路で ForwardAuth と Introspection を併用しません。
Cookie を有効にすると無制限の Bearer 発行にも共有 Redis が必要です。
障害時も発行済みの無制限トークンを検証できる構成では、readiness が HTTP 200 と `degraded` を返します。

Redis は永続化した共有 primary に `noeviction` を設定します。
復元やフェイルオーバーで消費記録が戻る可能性がある場合は、運用者が全レプリカの発行、認可、書き込みを停止します。
WAIT だけでは消費記録の保持を保証できません。
全レプリカで `cookieConfigGeneration` を更新し、証拠の有効期間が過ぎ、旧有限 Bearer が期限切れまたは失効したことを確認してから再開します。
利用上限の変更時やロールバック時にも世代を進め、古い世代を再利用しません。
全レプリカの停止と設定の一致を確認できない場合は再開しません。
