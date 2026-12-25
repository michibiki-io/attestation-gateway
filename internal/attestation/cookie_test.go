package attestation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michibiki-io/attestation-gateway/internal/audit"
	"github.com/michibiki-io/attestation-gateway/internal/turnstile"
)

const registration = `version: 2
cookieConfigGeneration: 7
providers:
  default: {type: turnstile, secretEnv: TURNSTILE_SECRET_KEY}
applications:
  - id: site
    origins: [https://www.example.test]
    provider: default
    action: submit
    siteKey: widget
    audiences: [read, send, edit, other, legacy, once]
audiences:
  read: {transports: [cookie, bearer], maxUses: unlimited, singleUse: false}
  edit: {maxUses: 3}
  legacy: {transports: [bearer], maxUses: unlimited}
  once: {transports: [bearer], singleUse: true, maxUses: 1}
challengeProfiles:
  contact:
    appId: site
    origin: https://www.example.test
    returnPath: /contact/
    audiences: [read, send, edit]
    requiredAvailableAudiences: [send]
  second:
    appId: site
    origin: https://www.example.test
    returnPath: /other/
    audiences: [other]
`

func cookieEnv(t testing.TB) map[string]string {
	e := testEnv(t)
	for _, k := range []string{"ATTESTATION_APP_ID", "ATTESTATION_ORIGINS", "ATTESTATION_AUDIENCES", "ATTESTATION_ACTION"} {
		delete(e, k)
	}
	e["ATTESTATION_CONFIG_YAML"] = registration
	e["TRUSTED_PROXY_CIDRS"] = "192.0.2.1/32"
	e["REDIS_ADDR"] = "localhost:6379"
	e["REDIS_KEY_PREFIX"] = fmt.Sprintf("fixture-%d", time.Now().UnixNano())
	return e
}

func TestProfiles(t *testing.T) {
	e := cookieEnv(t)
	c := fromEnv(t, e)
	if time.Duration(*c.Profiles["contact"].TTL) != time.Hour || c.bearer("send") || c.Audiences["send"].uses != 1 || c.allSingleUse || !c.usesRedis {
		t.Fatal("defaults")
	}
	e["ATTESTATION_CONFIG_YAML"] = strings.Replace(registration, "/contact/", "/forms/contact.html", 1)
	if c := fromEnv(t, e); c.Profiles["contact"].Return != "/forms/contact.html" {
		t.Fatal("document filename was not retained")
	}
	for _, pair := range [][2]string{
		{"3}", "0}"},
		{"3}", "-1}"},
		{"3}", "3.5}"},
		{"3}", "1001}"},
		{"3}", "many}"},
		{"3}", "3, transports: [bearer]}"},
		{"3}", "3, transports: []}"},
		{"3}", "3, transports: [other]}"},
		{"singleUse: false", "singleUse: true"},
		{"Generation: 7", "Generation: 0"},
		{"Generation: 7", "Generation: 2.5"},
		{"siteKey: widget", "siteKey: ''"},
		{"\naudiences:\n", "\n  - {id: duplicate, origins: [https://www.example.test], provider: default, audiences: [legacy]}\naudiences:\n"},
		{"origin: https", "origin: http"},
		{"/contact/", "//other"},
		{"[send]", "[read]"},
		{"[send]", "[other]"},
		{"[other]", "[send, other]"},
		{"returnPath: /other/", "tokenTTL: 61m\n    returnPath: /other/"},
	} {
		raw := strings.Replace(registration, pair[0], pair[1], 1)
		e["ATTESTATION_CONFIG_YAML"] = raw
		if _, err := loadConfig(func(k string) (string, bool) { v, ok := e[k]; return v, ok }); err == nil {
			t.Errorf("accepted %v", pair)
		}
	}
}

func browserRequest(path, body string) *http.Request {
	method := "GET"
	if body != "" {
		method = "POST"
	}
	r := httptest.NewRequest(method, "https://www.example.test/attestation/"+path, strings.NewReader(body))
	for k, v := range map[string]string{
		"X-Forwarded-Host":   "www.example.test",
		"X-Forwarded-Proto":  "https",
		"X-Forwarded-Method": "GET",
		"Origin":             "https://www.example.test", "Sec-Fetch-Site": "same-origin",
		"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document",
		"Content-Type": "application/x-www-form-urlencoded"} {
		r.Header.Set(k, v)
	}
	if strings.Contains(path, "verify/") {
		r.Header.Set("X-Forwarded-Method", "POST")
	}
	return r
}

func serve(g *Gateway, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w
}

func ticket(t *testing.T, g *Gateway, id string) string {
	t.Helper()
	w := serve(g, browserRequest("challenge/"+id, ""))
	m := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if w.Code != 200 || len(m) != 2 {
		t.Fatalf("ticket status %d", w.Code)
	}
	return m[1]
}

func complete(g *Gateway, id, raw, proof string) *httptest.ResponseRecorder {
	return serve(g, browserRequest("challenge/"+id+"/complete", url.Values{"ticket": {raw}, "cf-turnstile-response": {proof}}.Encode()))
}

func verifyCookie(g *Gateway, token, path string) *httptest.ResponseRecorder {
	r := browserRequest("api/v1/"+path, "")
	r.Header.Set("Cookie", token)
	return serve(g, r)
}

func replica(t *testing.T, c *Config) (*Gateway, *RedisStore) {
	addr := os.Getenv("ATTESTATION_INTEGRATION_REDIS")
	if addr == "" {
		t.Skip("set ATTESTATION_INTEGRATION_REDIS")
	}
	c.Redis.Addr = addr
	s := NewRedisStore(c)
	t.Cleanup(func() { s.Close() })
	if err := s.client.Ping(t.Context()).Err(); err != nil {
		t.Fatal(err)
	}
	s.pingOK.Store(true)
	return testGateway(t, c, &testProvider{}, s, nil), s
}

func TestCookieRedis(t *testing.T) {
	c := fromEnv(t, cookieEnv(t))
	g, s := replica(t, c)
	g2, _ := replica(t, c)
	raw := ticket(t, g, "contact")
	w := complete(g, "contact", raw, "fresh")
	if w.Code != 303 || len(w.Result().Cookies()) != 1 {
		t.Fatalf("issuance %d", w.Code)
	}
	ck := w.Result().Cookies()[0]
	token := ck.Name + "=" + ck.Value
	if complete(g2, "contact", raw, "different").Code != 401 || complete(g2, "second", ticket(t, g, "second"), "fresh").Code != 409 {
		t.Fatal("replay")
	}
	for _, path := range []string{"authorize/contact", "authorize/contact", "verify/read"} {
		if verifyCookie(g, token, path).Code != 204 {
			t.Fatal(path)
		}
	}
	for k, v := range map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-site", "X-Forwarded-Host": "www.example.test:8443",
		"X-Forwarded-Proto":   "http",
		"X-Forwarded-Method":  "OPTIONS",
		"X-Attestation-Token": "mixed"} {
		r := browserRequest("api/v1/verify/send", "")
		r.Header.Set("Cookie", token)
		r.Header.Set(k, v)
		if serve(g, r).Code != 403 {
			t.Fatal(k)
		}
	}
	bearer := parseIssued(t, exchangeRequest(g, "bearer", "legacy"))
	for _, bad := range []string{token + "; " + token, token + "x", ck.Name + "=", ck.Name + "=" + bearer, ck.Name + "=" + strings.Repeat("x", 4000)} {
		if verifyCookie(g, bad, "verify/send").Code != 401 || verifyCookie(g, bad, "authorize/contact").Code != 303 {
			t.Fatal("invalid cookie accepted")
		}
	}
	if forwardRequest(g, ck.Value, "legacy").Code != 401 {
		t.Fatal("swapped token")
	}
	for _, a := range []string{"edit", "send"} {
		var wins atomic.Int32
		var group sync.WaitGroup
		for i := range 100 {
			group.Go(func() {
				w := verifyCookie([]*Gateway{g, g2}[i%2], token, "verify/"+a)
				if w.Code == 204 {
					wins.Add(1)
				} else if w.Code != 401 {
					t.Errorf("unexpected %d", w.Code)
				}
			})
		}
		group.Wait()
		if int(wins.Load()) != c.Audiences[a].uses {
			t.Fatal("quota", a, wins.Load())
		}
		want := 204
		if a == "send" {
			want = 303
		}
		if verifyCookie(g, token, "authorize/contact").Code != want {
			t.Fatal("document", a)
		}
	}
	pending := ticket(t, g, "contact")
	s.pingOK.Store(false)
	if exchangeRequest(g, "down", "legacy").Code != 503 || forwardRequest(g, bearer, "legacy").Code != 204 || verifyCookie(g, token, "verify/read").Code != 204 || verifyCookie(g, token, "authorize/contact").Code != 503 {
		t.Fatal("outage handling")
	}
	if !strings.Contains(serve(g, httptest.NewRequest("GET", "/readyz", nil)).Body.String(), "degraded") {
		t.Fatal("mixed readiness")
	}
	p := c.Profiles["contact"]
	p.Required = nil
	c.Profiles["contact"] = p
	if verifyCookie(g, token, "authorize/contact").Code != 204 {
		t.Fatal("empty required set")
	}
	s.pingOK.Store(true)
	c.Generation++
	if complete(g, "contact", pending, "new").Code != 401 || verifyCookie(g, token, "verify/read").Code != 401 || verifyCookie(g, token, "authorize/contact").Code != 303 {
		t.Fatal("generation")
	}
}

func TestIssuanceRace(t *testing.T) {
	c := fromEnv(t, cookieEnv(t))
	g, _ := replica(t, c)
	other, _ := replica(t, c)
	a, b := ticket(t, g, "contact"), ticket(t, g, "second")
	var group sync.WaitGroup
	var wins atomic.Int32
	for _, f := range []func() *httptest.ResponseRecorder{
		func() *httptest.ResponseRecorder { return complete(g, "contact", a, "race") },
		func() *httptest.ResponseRecorder { return complete(other, "contact", a, "race") },
		func() *httptest.ResponseRecorder { return complete(other, "second", b, "race") },
		func() *httptest.ResponseRecorder { return exchangeRequest(other, "race", "legacy") },
		func() *httptest.ResponseRecorder { return exchangeRequest(g, "race", "once") },
	} {
		group.Go(func() {
			switch w := f(); w.Code {
			case 200, 303:
				wins.Add(1)
			case 401, 409:
			default:
				t.Errorf("race %d", w.Code)
			}
		})
	}
	group.Wait()
	if wins.Load() != 1 {
		t.Fatal(wins.Load())
	}
}

func TestChallengeRateLimits(t *testing.T) {
	c := fromEnv(t, cookieEnv(t))
	c.ExchangeLimit = 2
	g, _ := replica(t, c)
	now := time.Now()
	g.now = func() time.Time { return now }
	status := func(source int) int {
		r := browserRequest("challenge/contact", "")
		r.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", source))
		return serve(g, r).Code
	}
	for n := range 25 {
		want := http.StatusTooManyRequests
		if n < c.ExchangeLimit {
			want = http.StatusOK
		}
		if got := status(1); got != want {
			t.Fatalf("one source, request %d: got %d, want %d", n, got, want)
		}
	}
	for source := 2; source <= 10; source++ {
		for range c.ExchangeLimit {
			if got := status(source); got != http.StatusOK {
				t.Fatalf("source %d before profile limit: got %d", source, got)
			}
		}
	}
	if got := status(11); got != http.StatusTooManyRequests {
		t.Fatalf("after profile limit: got %d", got)
	}
}

type ambiguous struct{ *RedisStore }

func (a ambiguous) use(ctx context.Context, key string, n int, consume bool) string {
	a.RedisStore.use(ctx, key, n, consume)
	return unavailable
}

func TestLostReply(t *testing.T) {
	c := fromEnv(t, cookieEnv(t))
	g, s := replica(t, c)
	key := c.rightKey("fixture", "send")
	if s.create(t.Context(), key, 1, time.Now().Add(time.Minute)) != "" {
		t.Fatal("create")
	}
	g.browser = ambiguous{s}
	if g.right(t.Context(), "fixture", "send", "contact", true) != unavailable || s.use(t.Context(), key, 1, false) != "TOKEN_NOT_AVAILABLE" {
		t.Fatal("lost reply refunded")
	}
}

func TestBrowserClaimsAndTrust(t *testing.T) {
	c := fromEnv(t, cookieEnv(t))
	g := testGateway(t, c, &testProvider{}, NewRedisStore(c), nil)
	defer g.replay.(*RedisStore).Close()
	raw, b := g.mint("contact", cookieType)
	for name, change := range map[string]func(*browserClaims){
		"issuer":     func(x *browserClaims) { x.Issuer = "https://other.example.test" },
		"app":        func(x *browserClaims) { x.App = "other" },
		"origin":     func(x *browserClaims) { x.Origin += ":8443" },
		"profile":    func(x *browserClaims) { x.Profile = "second" },
		"expiry":     func(x *browserClaims) { x.Expires++ },
		"future":     func(x *browserClaims) { x.Issued += 60; x.Expires += 60 },
		"generation": func(x *browserClaims) { x.Generation-- },
		"audience":   func(x *browserClaims) { x.Aud = []string{"other"} },
		"limit":      func(x *browserClaims) { x.Caps = []int{0, 2, 3} },
		"provider":   func(x *browserClaims) { x.Provider = "different" },
		"action":     func(x *browserClaims) { x.Action = "different" },
	} {
		bad := b
		change(&bad)
		signed, err := c.sign(cookieType, bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, valid := g.credential(signed, "contact", cookieType); valid {
			t.Error(name)
		}
	}
	if _, valid := g.credential(raw, "contact", ticketType); valid {
		t.Fatal("cookie accepted as ticket")
	}
	cookie := cookieName("contact") + "=" + raw
	for _, site := range []string{"none", "cross-site", "same-site", "same-origin"} {
		r := browserRequest("api/v1/authorize/contact", "")
		r.Header.Set("Sec-Fetch-Site", site)
		if w := serve(g, r); w.Code != 303 || w.Header().Get("Location") != "https://www.example.test/attestation/challenge/contact" {
			t.Fatal(site)
		}
		r.Header.Set("Sec-Fetch-Mode", "cors")
		if serve(g, r).Code != 403 {
			t.Fatal("fetch as document")
		}
	}
	for _, sites := range [][]string{nil, {"unknown"}, {"same-origin", "same-origin"}} {
		r := browserRequest("api/v1/authorize/contact", "")
		r.Header["Sec-Fetch-Site"] = sites
		if w := serve(g, r); w.Code != 403 || w.Header().Get("Location") != "" {
			t.Fatalf("ambiguous navigation metadata %v: %d", sites, w.Code)
		}
	}
	for _, v := range []string{"", "null", "https://other.example.test", "https://www.example.test:8443"} {
		r := browserRequest("api/v1/verify/read", "")
		r.Header.Set("Cookie", cookie)
		r.Header.Set("Origin", v)
		if serve(g, r).Code != 403 {
			t.Fatal(v)
		}
	}
	r := browserRequest("api/v1/verify/read", "")
	r.Header.Set("Cookie", cookie)
	r.Header.Del("Origin")
	if serve(g, r).Code != 403 {
		t.Fatal("missing POST origin")
	}
	r.Header.Set("X-Forwarded-Method", "GET")
	if serve(g, r).Code != 204 {
		t.Fatal("same-origin GET")
	}
	r.Header.Add("Sec-Fetch-Site", "same-origin")
	if serve(g, r).Code != 403 {
		t.Fatal("duplicate metadata")
	}
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.RemoteAddr = "198.51.100.1:3456"
	if serve(g, r).Code != 403 {
		t.Fatal("untrusted peer")
	}
	r.RemoteAddr = "192.0.2.1:3456"
	r.Header.Add("X-Forwarded-Host", "www.example.test")
	if serve(g, r).Code != 403 {
		t.Fatal("duplicate destination")
	}
	g.now = func() time.Time { return time.Unix(b.Expires, 0) }
	if verifyCookie(g, cookie, "verify/read").Code != 401 || verifyCookie(g, cookie, "authorize/contact").Code != 303 {
		t.Fatal("expired")
	}
}

func TestIssuanceFailures(t *testing.T) {
	c := fromEnv(t, cookieEnv(t))
	g, s := replica(t, c)
	tkt := ticket(t, g, "contact")
	if w := complete(g, "second", tkt, "x"); w.Code != 401 {
		t.Fatal("wrong profile")
	}
	if w := complete(g, "contact", tkt, "other-host"); w.Code != 403 || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("hostname")
	}
	if w := exchangeRequest(g, "unused", "send"); w.Code != 403 {
		t.Fatal("cookie-only exchange")
	}
	tkt = ticket(t, g, "contact")
	s.pingOK.Store(false)
	if w := complete(g, "contact", tkt, "ok"); w.Code != 503 || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "" {
		t.Fatal("store outage")
	}
	if w := serve(g, browserRequest("challenge/contact", "")); w.Code != 503 {
		t.Fatal("store outage on GET")
	}
	s.pingOK.Store(true)
	raw, _ := g.mint("contact", cookieType)
	for _, path := range []string{"verify/send", "authorize/contact"} {
		r := browserRequest("api/v1/"+path, "")
		r.Header.Set("Cookie", cookieName("contact")+"="+raw)
		ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()
		if w := serve(g, r.WithContext(ctx)); w.Code != 504 || w.Header().Get("Location") != "" {
			t.Fatal(path, w.Code)
		}
	}
	if verifyCookie(g, cookieName("contact")+"="+raw, "verify/edit").Code != 401 {
		t.Fatal("missing right")
	}
}

func TestUnlimitedProfiles(t *testing.T) {
	e := cookieEnv(t)
	e["ATTESTATION_CONFIG_YAML"] = `version: 2
providers: {default: {type: turnstile, secretEnv: TURNSTILE_SECRET_KEY}}
applications:
  - {id: site, origins: [https://www.example.test], provider: default, siteKey: widget, audiences: [read]}
audiences: {read: {maxUses: unlimited, transports: [cookie, bearer]}}
cookieConfigGeneration: 1
challengeProfiles:
  site: {appId: site, origin: https://www.example.test, returnPath: /, audiences: [read]}
`
	c := fromEnv(t, e)
	if !c.usesRedis || c.allSingleUse {
		t.Fatal("all unlimited profiles still require issuance state")
	}
	delete(e, "REDIS_ADDR")
	if _, err := loadConfig(func(k string) (string, bool) { v, ok := e[k]; return v, ok }); err == nil {
		t.Fatal("missing issuance store accepted")
	}
	e["ATTESTATION_CONFIG_YAML"] = strings.Split(e["ATTESTATION_CONFIG_YAML"], "cookieConfigGeneration")[0]
	if fromEnv(t, e).usesRedis {
		t.Fatal("unlimited bearer required Redis")
	}
}

type fixtureProvider struct {
	response *turnstile.VerifyResponse
	err      error
}

func (f fixtureProvider) Verify(context.Context, turnstile.VerifyRequest) (*turnstile.VerifyResponse, error) {
	return f.response, f.err
}

type failedInitialization struct{ *RedisStore }

func (f failedInitialization) create(ctx context.Context, key string, n int, expiry time.Time) string {
	if strings.HasSuffix(key, ":edit") {
		return unavailable
	}
	return f.RedisStore.create(ctx, key, n, expiry)
}

func TestCompletionPolicyAndAudit(t *testing.T) {
	c := fromEnv(t, cookieEnv(t))
	g, s := replica(t, c)
	var events bytes.Buffer
	g.ops = &events
	g.record = func(d audit.Decision) { _ = json.NewEncoder(&events).Encode(d) }
	raw := ticket(t, g, "contact")
	proof := "fixture-secret-evidence"
	data := url.Values{"ticket": {raw}, "cf-turnstile-response": {proof}}.Encode()
	for _, key := range []string{"Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "X-Forwarded-Host"} {
		r := browserRequest("challenge/contact/complete", data)
		r.Header.Del(key)
		if w := serve(g, r); w.Code != 403 || w.Header().Get("Set-Cookie") != "" {
			t.Fatal(key)
		}
	}
	if w := serve(g, browserRequest("challenge/contact/complete", data+"&ticket=duplicate")); w.Code != 400 {
		t.Fatal("duplicate ticket")
	}
	original := g.providers["default"]
	g.providers["default"] = fixtureProvider{response: &turnstile.VerifyResponse{Success: true, Hostname: "www.example.test", Action: "wrong"}}
	if w := complete(g, "contact", raw, proof); w.Code != 403 || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("action mismatch")
	}
	for err, status := range map[error]int{errors.New("provider outage"): 503, context.DeadlineExceeded: 504} {
		g.providers["default"] = fixtureProvider{err: err}
		w := complete(g, "contact", ticket(t, g, "contact"), proof)
		if w.Code != status || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "" {
			t.Fatal(status, w.Code)
		}
	}
	g.providers["default"] = original
	g.browser = failedInitialization{s}
	w := complete(g, "contact", ticket(t, g, "contact"), proof)
	if w.Code != 503 || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("partial initialization")
	}
	g.browser = s
	if exchangeRequest(g, proof, "legacy").Code != 409 {
		t.Fatal("proof released after uncertain issuance")
	}
	w = complete(g, "contact", ticket(t, g, "contact"), "new-"+proof)
	if w.Code != 303 {
		t.Fatal(w.Code)
	}
	for _, secret := range []string{proof, raw, w.Result().Cookies()[0].Value, "__Host-attestation", "www.example.test", "192.0.2.1"} {
		if strings.Contains(events.String(), secret) {
			t.Fatal("sensitive audit or operation field")
		}
	}
}

func TestPolicyRollover(t *testing.T) {
	c := fromEnv(t, cookieEnv(t))
	g, s := replica(t, c)
	pending := ticket(t, g, "contact")
	w := complete(g, "contact", ticket(t, g, "contact"), "fixture")
	if w.Code != 303 {
		t.Fatal(w.Code)
	}
	ck := w.Result().Cookies()[0]
	cookie := ck.Name + "=" + ck.Value
	b, valid := g.credential(ck.Value, "contact", cookieType)
	if !valid {
		t.Fatal("credential")
	}
	key := s.prefix + c.rightKey(b.ID, "send")
	if verifyCookie(g, cookie, "verify/send").Code != 204 {
		t.Fatal("first use")
	}
	// Simulate restoration of the spent record while serving is halted.
	if err := s.client.Set(t.Context(), key, "1", time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	c.Generation++
	if verifyCookie(g, cookie, "verify/send").Code != 401 || complete(g, "contact", pending, "another").Code != 401 {
		t.Fatal("pre-restore credential")
	}
	if v, err := s.client.Get(t.Context(), key).Result(); err != nil || v != "1" {
		t.Fatal("old grant reached store")
	}
}

func TestSelectedProfileAndHeader(t *testing.T) {
	env := cookieEnv(t)
	env["VERIFY_HEADER_NAME"] = "X-Example-Token"
	c := fromEnv(t, env)
	g, _ := replica(t, c)
	token := parseIssued(t, exchangeRequest(g, "bearer-read", "read"))
	r := browserRequest("api/v1/verify/read", "")
	r.Header.Set(c.Server.VerifyHeader, token)
	r.Header.Set("Cookie", cookieName("second")+"=unrelated")
	if serve(g, r).Code != 204 {
		t.Fatal("unrelated cookie")
	}
	r.Header.Add("Cookie", cookieName("contact")+"=")
	if serve(g, r).Code != 403 {
		t.Fatal("mixed credentials")
	}
	r.Header.Del("Cookie")
	r.Header.Add(c.Server.VerifyHeader, token)
	if serve(g, r).Code != 401 {
		t.Fatal("ambiguous header")
	}
}
