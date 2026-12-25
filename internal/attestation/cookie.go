package attestation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"
)

const cookieType = "attestation-cookie+jwt"
const ticketType = "attestation-ticket+jwt"
const ticketTTL = 5 * time.Minute
const maxJWT = 3800

type browserClaims struct {
	Issuer     string   `json:"iss"`
	App        string   `json:"sub"`
	Profile    string   `json:"profile"`
	Origin     string   `json:"origin"`
	Provider   string   `json:"provider"`
	Action     string   `json:"action"`
	Generation int64    `json:"generation"`
	Aud        []string `json:"aud"`
	Caps       []int    `json:"limits"`
	Issued     int64    `json:"iat"`
	Expires    int64    `json:"exp"`
	ID         string   `json:"jti"`
}

func (c *Config) browserPolicy(id string) browserClaims {
	p := c.Profiles[id]
	a := c.apps[p.AppID]
	return browserClaims{
		Issuer: c.Token.Issuer, App: a.ID, Profile: id, Origin: p.Origin,
		Provider: a.Provider, Action: *a.Action, Generation: int64(c.Generation),
		Aud: p.Audiences, Caps: p.caps,
	}
}

func (g *Gateway) mint(id, kind string) (string, browserClaims) {
	b := g.cfg.browserPolicy(id)
	var nonce [16]byte
	rand.Read(nonce[:])
	b.ID = hex.EncodeToString(nonce[:])
	b.Issued = g.now().Unix()
	ttl := time.Duration(*g.cfg.Profiles[id].TTL)
	if kind == ticketType {
		ttl = ticketTTL
	}
	b.Expires = b.Issued + int64(ttl/time.Second)
	raw, err := g.cfg.sign(kind, b)
	if err != nil || len(raw) > maxJWT {
		return "", b
	}
	return raw, b
}

func (g *Gateway) credential(raw, id, kind string) (browserClaims, bool) {
	var b browserClaims
	if len(raw) > maxJWT {
		return b, false
	}
	data, ok := g.cfg.payload(raw, kind)
	var fields map[string]json.RawMessage
	if !ok || strictObject(data, &fields) != nil {
		return b, false
	}
	required := [...]string{"iss", "sub", "profile", "origin", "provider", "action", "generation", "aud", "limits", "iat", "exp", "jti"}
	if len(fields) != len(required) {
		return b, false
	}
	for _, name := range required {
		if fields[name] == nil || string(fields[name]) == "null" {
			return b, false
		}
	}
	if strings.Contains(string(fields["limits"]), "null") || json.Unmarshal(data, &b) != nil {
		return b, false
	}
	want := g.cfg.browserPolicy(id)
	ttl := time.Duration(*g.cfg.Profiles[id].TTL)
	if kind == ticketType {
		ttl = ticketTTL
	}
	now := g.now().Unix()
	_, err := hex.DecodeString(b.ID)
	return b, err == nil && len(b.ID) == 32 && b.Issued > 0 && b.Issued <= now+30 && b.Expires > now &&
		b.Expires-b.Issued == int64(ttl/time.Second) &&
		b.Issuer == want.Issuer && b.App == want.App && b.Profile == want.Profile && b.Origin == want.Origin &&
		b.Generation == want.Generation && b.Action == want.Action && b.Provider == want.Provider &&
		slices.Equal(b.Aud, want.Aud) && slices.Equal(b.Caps, want.Caps)
}

func one(r *http.Request, key string) string {
	v := r.Header.Values(key)
	if len(v) != 1 || len(v[0]) > 1024 || strings.Contains(v[0], ",") {
		return ""
	}
	return v[0]
}

func (c *Config) destination(r *http.Request) string {
	if !allowedIP(tcpIP(r), c.PublicProxies) || one(r, "X-Forwarded-Proto") != "https" {
		return ""
	}
	o, _, ok := c.origin("https://" + one(r, "X-Forwarded-Host"))
	if !ok {
		return ""
	}
	return o
}

func navigation(r *http.Request) bool {
	site := one(r, "Sec-Fetch-Site")
	return (site == "same-origin" || site == "same-site" || site == "cross-site" || site == "none") &&
		one(r, "Sec-Fetch-Mode") == "navigate" && one(r, "Sec-Fetch-Dest") == "document"
}

func sameOrigin(r *http.Request, p Profile, method string) bool {
	return one(r, "Sec-Fetch-Site") == "same-origin" && (one(r, "Origin") == p.Origin || method == "GET" && len(r.Header.Values("Origin")) == 0)
}

func cookieName(id string) string { return "__Host-attestation-" + id }

func selected(r *http.Request, id string) (string, bool) {
	var raw string
	found := false
	size := 0
	for _, line := range r.Header.Values("Cookie") {
		size += len(line)
		if size > 16384 {
			return "", true
		}
		for field := range strings.SplitSeq(line, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(field), "=")
			if strings.TrimSpace(k) != cookieName(id) {
				continue
			}
			if found || !ok || k != cookieName(id) || v == "" || len(v) > maxJWT {
				return "", true
			}
			raw = v
			found = true
		}
	}
	return raw, found
}

func (g *Gateway) apiCredential(ctx context.Context, r *http.Request, aud string, tokens []string) verification {
	c := g.cfg
	denied := verification{code: "POLICY_DENIED"}
	if slices.Contains(c.Audiences[aud].Transports, "cookie") {
		origin := c.destination(r)
		method := one(r, "X-Forwarded-Method")
		if origin == "" || !slices.Contains([]string{"GET", "POST", "PUT", "PATCH", "DELETE"}, method) {
			return denied
		}
		id := c.mappings[origin+"/"+aud]
		if id != "" {
			raw, found := selected(r, id)
			if found && len(tokens) > 0 {
				return denied
			}
			if len(tokens) == 0 {
				p := c.Profiles[id]
				if !sameOrigin(r, p, method) {
					return denied
				}
				b, ok := g.credential(raw, id, cookieType)
				if !ok {
					return verification{code: "TOKEN_INVALID"}
				}
				return verification{claims: Claims{AppID: b.App, Audience: aud}, acceptedPolicy: true, code: g.right(ctx, b.ID, aud, id, true)}
			}
		} else if len(tokens) == 0 {
			return denied
		}
	}
	if !c.bearer(aud) {
		return denied
	}
	if len(tokens) == 0 || len(tokens) == 1 && tokens[0] == "" {
		return verification{code: "TOKEN_MISSING"}
	}
	if len(tokens) != 1 {
		return verification{code: "TOKEN_INVALID"}
	}
	return g.verifyAndConsume(ctx, tokens[0], aud)
}

func (g *Gateway) document(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := g.cfg.Profiles[id]
	fail := func(status int, code string) {
		g.emit("forwardauth.denied", status, code, p.AppID, "", false)
		responseError(w, status, code)
	}
	if !ok || r.Method != "GET" || one(r, "X-Forwarded-Method") != "GET" || g.cfg.destination(r) != p.Origin || !navigation(r) {
		fail(403, "POLICY_DENIED")
		return
	}
	source, _ := g.source(r, true)
	if !g.verifyLimiter.allow(g.now(), source, g.cfg.VerifyLimit) {
		fail(429, "RATE_LIMITED")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), g.cfg.RequestTimeout)
	defer cancel()
	raw, _ := selected(r, id)
	b, valid := g.credential(raw, id, cookieType)
	if valid {
		for _, aud := range p.Required {
			code := g.right(ctx, b.ID, aud, id, false)
			if code == "TOKEN_NOT_AVAILABLE" {
				valid = false
				continue
			}
			if code != "" {
				fail(verificationStatus(code), code)
				return
			}
		}
	}
	if ctx.Err() != nil {
		fail(504, "REQUEST_TIMEOUT")
		return
	}
	if valid {
		g.emit("token.verify", 204, "", p.AppID, "", false)
		w.WriteHeader(204)
		return
	}
	g.emit("token.verify", 303, "ATTESTATION_REQUIRED", p.AppID, "", true)
	w.Header().Set("Location", p.Origin+g.cfg.Server.Subpath+"/challenge/"+id)
	w.WriteHeader(303)
}
