package attestation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michibiki-io/attestation-gateway/internal/firebaseappcheck"
	"github.com/michibiki-io/attestation-gateway/internal/turnstile"
)

func testEnv(t *testing.T) map[string]string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"ATTESTATION_ISSUER": "https://attest.example.test", "ATTESTATION_ACTIVE_KID": "key-a",
		"ATTESTATION_PRIVATE_KEY_B64": base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})),
		"ATTESTATION_APP_ID":          "site", "ATTESTATION_ORIGINS": "https://www.example.test",
		"ATTESTATION_AUDIENCES": "api-a,api-b", "TURNSTILE_SECRET_KEY": "fixture", "ATTESTATION_ACTION": "submit",
	}
}

func fromEnv(t *testing.T, env map[string]string) *Config {
	t.Helper()
	cfg, err := loadConfig(func(key string) (string, bool) { value, ok := env[key]; return value, ok })
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestConfigurationForms(t *testing.T) {
	env := testEnv(t)
	c := fromEnv(t, env)
	if c.usesRedis || c.Token.SingleUse.Enabled || c.AdminEnabled || c.Introspection != nil {
		t.Fatal("unexpected defaults")
	}
	for _, key := range []string{"ATTESTATION_APP_ID", "ATTESTATION_ORIGINS", "ATTESTATION_AUDIENCES", "ATTESTATION_ACTION"} {
		delete(env, key)
	}
	env["ATTESTATION_CONFIG_YAML"] = `version: 1
providers:
  default: {type: turnstile, secretEnv: TURNSTILE_SECRET_KEY}
applications:
  - {id: site, origins: ["https://www.example.test:443"], provider: default, action: submit, audiences: [api-a, api-b]}
audiences:
  api-a: {singleUse: true}
redis: {addr: "redis:6379"}
`
	c = fromEnv(t, env)
	if !c.usesRedis || c.allSingleUse || !c.audiences["api-a"] || c.audiences["api-b"] || !c.origins["https://www.example.test"] {
		t.Fatal("wrong resolved YAML policy")
	}
	for _, tail := range []string{"version: 1\n", "extra: true\n", "introspection: null\n"} {
		original := env["ATTESTATION_CONFIG_YAML"]
		env["ATTESTATION_CONFIG_YAML"] += tail
		cfg, err := loadConfig(func(key string) (string, bool) { value, ok := env[key]; return value, ok })
		if err == nil || cfg != nil {
			t.Fatal("misconfigured YAML accepted")
		}
		env["ATTESTATION_CONFIG_YAML"] = original
	}
}

type testProvider struct{ calls atomic.Int32 }

func (p *testProvider) Verify(_ context.Context, req turnstile.VerifyRequest) (*turnstile.VerifyResponse, error) {
	p.calls.Add(1)
	host := "www.example.test"
	if req.Token == "other-host" {
		host = "other.example.test"
	}
	return &turnstile.VerifyResponse{Success: true, Hostname: host, Action: "submit"}, nil
}

type firebaseDouble struct {
	calls  atomic.Int32
	single bool
}

func (p *firebaseDouble) Exchange(_ context.Context, single bool) (*firebaseappcheck.ExchangeResult, error) {
	p.calls.Add(1)
	p.single = single
	return &firebaseappcheck.ExchangeResult{Token: "firebase-output", ExpireTimeMillis: 1234}, nil
}

func testGateway(t *testing.T, c *Config, p *testProvider, store ReplayStore, fb map[string]firebaseappcheck.Exchanger) *Gateway {
	t.Helper()
	g, err := New(c, map[string]turnstile.Verifier{"default": p}, fb, store, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func exchangeRequest(g *Gateway, proof, audience string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/attestation/api/v1/exchange", strings.NewReader(fmt.Sprintf(`{"appId":"site","audience":%q,"proof":%q}`, audience, proof)))
	req.Header.Set("Origin", "https://www.example.test")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, req)
	return w
}

func parseIssued(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	if w.Code != 200 {
		t.Fatalf("exchange: HTTP %d %s", w.Code, w.Body)
	}
	var body struct{ Token string }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Token == "" {
		t.Fatal("missing issued token")
	}
	return body.Token
}

func forwardRequest(g *Gateway, raw, aud string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/attestation/api/v1/verify/"+aud, nil)
	r.Header.Set("X-Attestation-Token", raw)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w
}

func configureTestIntrospection(c *Config) {
	on, limit := true, 1000
	c.Introspection = &IntrospectionConfig{Enabled: &on, RateLimitIP: &limit, RateLimitClient: &limit,
		Clients: []IntrospectionClient{
			{ID: "backend-a", Enabled: &on, Audience: "api-a", secret: strings.Repeat("a", 43)},
			{ID: "backend-b", Enabled: &on, Audience: "api-b", secret: strings.Repeat("b", 43)},
		}}
}

func introspectRequest(g *Gateway, raw, client, secret string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "https://attest.example.test/attestation/api/v1/introspect",
		strings.NewReader(url.Values{"token": {raw}, "token_type_hint": {"unknown"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth(client, secret)
	w := httptest.NewRecorder()
	g.IntrospectionHandler().ServeHTTP(w, r)
	return w
}

func TestReusableVerificationAndFirebase(t *testing.T) {
	cfg := fromEnv(t, testEnv(t))
	configureTestIntrospection(cfg)
	p, fb := &testProvider{}, &firebaseDouble{}
	g := testGateway(t, cfg, p, nil, map[string]firebaseappcheck.Exchanger{"site": fb})
	denied := exchangeRequest(g, "unused", "unknown")
	if denied.Code != 403 || p.calls.Load() != 0 {
		t.Fatalf("unexpected early outcome: %d", denied.Code)
	}
	mismatch := exchangeRequest(g, "other-host", "api-a")
	if mismatch.Code != 403 {
		t.Fatalf("expected hostname mismatch: %d", mismatch.Code)
	}
	issued := exchangeRequest(g, "first", "api-a")
	if fb.calls.Load() != 1 || fb.single || !bytes.Contains(issued.Body.Bytes(), []byte(`"firebaseAppCheck"`)) {
		t.Fatal("Firebase adapter contract not met")
	}
	token := parseIssued(t, issued)
	for n := 0; n < 2; n++ {
		forward := forwardRequest(g, token, "api-a")
		if forward.Code != 204 || forward.Header().Get("X-Attestation-App-ID") != "site" {
			t.Fatal("reusable ForwardAuth failed")
		}
		active := introspectRequest(g, token, "backend-a", strings.Repeat("a", 43))
		if active.Code != 200 || !strings.Contains(active.Body.String(), `"active":true`) {
			t.Fatalf("inactive response: %s", active.Body)
		}
	}
	if denied := introspectRequest(g, token, "backend-b", strings.Repeat("b", 43)); denied.Code != 200 || strings.TrimSpace(denied.Body.String()) != `{"active":false}` {
		t.Fatalf("unexpected audience result: %d %s", denied.Code, denied.Body)
	}
	if denied := introspectRequest(g, token, "backend-a", strings.Repeat("b", 43)); denied.Code != 401 || denied.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("invalid client credentials were not rejected")
	}
}

func TestActualRedisMixedPaths(t *testing.T) {
	addr := os.Getenv("ATTESTATION_INTEGRATION_REDIS")
	if addr == "" {
		t.Skip("ATTESTATION_INTEGRATION_REDIS is unset")
	}
	env := testEnv(t)
	env["ATTESTATION_SINGLE_USE_ENABLED"] = "true"
	env["REDIS_ADDR"] = addr
	env["REDIS_KEY_PREFIX"] = fmt.Sprintf("test-%d", time.Now().UnixNano())
	env["RATE_LIMIT_VERIFY"] = "1000"
	c := fromEnv(t, env)
	configureTestIntrospection(c)
	a, b := NewRedisStore(c), NewRedisStore(c)
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for _, s := range []*RedisStore{a, b} {
		if err := s.client.Ping(ctx).Err(); err != nil {
			t.Fatal(err)
		}
		s.pingOK.Store(true)
	}
	g1, g2 := testGateway(t, c, &testProvider{}, a, nil), testGateway(t, c, &testProvider{}, b, nil)
	single := parseIssued(t, exchangeRequest(g1, "cross-replica-introspection", "api-a"))
	w := introspectRequest(g1, single, "backend-a", strings.Repeat("a", 43))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"active":true`) {
		t.Fatalf("first replica: HTTP %d %s", w.Code, w.Body)
	}
	w = introspectRequest(g2, single, "backend-a", strings.Repeat("a", 43))
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"active":false}` {
		t.Fatalf("second replica: HTTP %d %s", w.Code, w.Body)
	}
	token := parseIssued(t, exchangeRequest(g1, "parallel", "api-a"))
	if r := introspectRequest(g2, token, "backend-a", strings.Repeat("b", 43)); r.Code != 401 {
		t.Fatal("credential refusal expected")
	}
	if r := forwardRequest(g2, token, "api-b"); r.Code != 403 {
		t.Fatal("wrong audience refusal expected")
	}

	var success, denied atomic.Int32
	var requests sync.WaitGroup
	for n := 0; n < 100; n++ {
		requests.Go(func() {
			if n%2 == 0 {
				w := forwardRequest(g1, token, "api-a")
				switch w.Code {
				case 204:
					success.Add(1)
				case 401:
					denied.Add(1)
				}
			} else {
				w := introspectRequest(g2, token, "backend-a", strings.Repeat("a", 43))
				if w.Code != 200 {
					return
				}
				switch strings.TrimSpace(w.Body.String()) {
				case `{"active":false}`:
					denied.Add(1)
				default:
					if strings.Contains(w.Body.String(), `"active":true`) {
						success.Add(1)
					}
				}
			}
		})
	}
	requests.Wait()
	if success.Load() != 1 || denied.Load() != 99 {
		t.Fatalf("got %d success, %d denied", success.Load(), denied.Load())
	}
	if r := exchangeRequest(g2, "parallel", "api-a"); r.Code != 409 {
		t.Fatal("proof reuse not rejected")
	}
	fresh := parseIssued(t, exchangeRequest(g1, "outage", "api-a"))
	a.pingOK.Store(false)
	if r := forwardRequest(g1, fresh, "api-a"); r.Code != 503 {
		t.Fatal("Redis failure did not close ForwardAuth")
	}
	if r := introspectRequest(g1, fresh, "backend-a", strings.Repeat("a", 43)); r.Code != 503 {
		t.Fatal("Redis failure did not close Introspection")
	}
	if r := forwardRequest(g2, fresh, "api-a"); r.Code != 204 {
		t.Fatal("unavailable store changed newer token")
	}
}

func TestDashboardThroughGateway(t *testing.T) {
	env := testEnv(t)
	env["ADMIN_DASHBOARD_ENABLED"] = "true"
	env["ADMIN_PROXY_CIDRS"] = "192.0.2.0/24"
	g := testGateway(t, fromEnv(t, env), &testProvider{}, nil, nil)
	router := g.Handler(nil)
	for _, path := range []string{"/attestation/admin/", "/attestation/admin/config.js"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, request)
		if w.Code != 401 {
			t.Fatalf("anonymous request: %d", w.Code)
		}
		request.Header.Set("X-Forwarded-User", "fixture-admin")
		w = httptest.NewRecorder()
		router.ServeHTTP(w, request)
		if w.Code != 200 || w.Body.Len() == 0 {
			t.Fatalf("authorized asset %s: %d", path, w.Code)
		}
	}
}
