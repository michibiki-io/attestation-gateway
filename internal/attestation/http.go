package attestation

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/michibiki-io/attestation-gateway/internal/firebaseappcheck"
	"github.com/michibiki-io/attestation-gateway/internal/turnstile"
)

const maxBody = 16 * 1024

func (g *Gateway) source(r *http.Request, forward bool) (string, string) {
	peer := tcpIP(r)
	if !peer.IsValid() {
		return "unknown", ""
	}
	if allowedIP(peer, g.cfg.PublicProxies) {
		raw := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
		parts := strings.Split(raw, ",")
		addresses := make([]netip.Addr, 0, len(parts))
		for _, part := range parts {
			addr, err := netip.ParseAddr(strings.TrimSpace(part))
			if err != nil || addr.Zone() != "" {
				return "peer:" + peer.String(), ""
			}
			addresses = append(addresses, addr.Unmap())
		}
		for i := len(addresses) - 1; i >= 0; i-- {
			if !allowedIP(addresses[i], g.cfg.PublicProxies) {
				return addresses[i].String(), addresses[i].String()
			}
		}
		return "peer:" + peer.String(), ""
	}
	if forward {
		return "peer:" + peer.String(), ""
	}
	return peer.String(), peer.String()
}

func requestBody(r *http.Request) ([]byte, string) {
	if r.ContentLength > maxBody {
		return nil, "BODY_TOO_LARGE"
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if len(body) > maxBody {
		return nil, "BODY_TOO_LARGE"
	}
	if err != nil || !utf8.Valid(body) {
		return nil, "INVALID_REQUEST"
	}
	return body, ""
}

func mediaType(r *http.Request, wanted string) bool {
	values := r.Header.Values("Content-Type")
	if len(values) != 1 {
		return false
	}
	value, params, err := mime.ParseMediaType(values[0])
	return err == nil && value == wanted && (params["charset"] == "" || strings.EqualFold(params["charset"], "utf-8"))
}

func (g *Gateway) exchange(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Add("Vary", "Origin")
	rawOrigins := r.Header.Values("Origin")
	var origin, hostname, app, aud string
	if len(rawOrigins) == 1 {
		o, h, valid := g.cfg.origin(rawOrigins[0])
		if valid && g.cfg.origins[o] {
			origin, hostname = o, h
			if r.Method == http.MethodPost {
				header.Set("Access-Control-Allow-Origin", rawOrigins[0])
			}
		}
	}
	fail := func(status int, code string) {
		g.emit("token.issue", status, code, app, aud, false)
		if r.Method == http.MethodHead {
			w.WriteHeader(status)
			return
		}
		responseError(w, status, code)
	}
	switch r.Method {
	case http.MethodPost, http.MethodOptions:
	default:
		header.Set("Allow", "POST, OPTIONS")
		fail(405, "METHOD_NOT_ALLOWED")
		return
	}
	if origin == "" {
		fail(403, "ORIGIN_DENIED")
		return
	}
	if r.Method == http.MethodOptions {
		methods := r.Header.Values("Access-Control-Request-Method")
		if len(methods) != 1 || methods[0] != "POST" {
			fail(403, "PREFLIGHT_DENIED")
			return
		}
		for _, field := range r.Header.Values("Access-Control-Request-Headers") {
			for _, name := range strings.Split(field, ",") {
				if !strings.EqualFold(strings.TrimSpace(name), "Content-Type") {
					fail(403, "PREFLIGHT_DENIED")
					return
				}
			}
		}
		header.Set("Access-Control-Allow-Origin", rawOrigins[0])
		header.Set("Access-Control-Allow-Methods", "POST")
		header.Set("Access-Control-Allow-Headers", "Content-Type")
		g.emit("token.issue", 204, "", "", "", false)
		w.WriteHeader(204)
		return
	}
	source, remoteIP := g.source(r, false)
	if !g.exchangeLimiter.allow(g.now(), source, g.cfg.ExchangeLimit) {
		fail(429, "RATE_LIMITED")
		return
	}
	if !mediaType(r, "application/json") {
		fail(415, "UNSUPPORTED_CONTENT_TYPE")
		return
	}
	body, code := requestBody(r)
	switch code {
	case "BODY_TOO_LARGE":
		fail(413, code)
		return
	case "INVALID_REQUEST":
		fail(400, code)
		return
	}
	var req map[string]string
	if strictObject(body, &req) != nil || len(req) != 3 || !identifier.MatchString(req["appId"]) ||
		!identifier.MatchString(req["audience"]) || strings.TrimSpace(req["proof"]) == "" || utf8.RuneCountInString(req["proof"]) > 2048 {
		fail(400, "INVALID_REQUEST")
		return
	}
	a, exists := g.cfg.apps[req["appId"]]
	if !exists || !g.cfg.bearer(req["audience"]) || !slices.Contains(a.Origins, origin) || !slices.Contains(a.Audiences, req["audience"]) {
		fail(403, "POLICY_DENIED")
		return
	}
	app, aud = a.ID, req["audience"]
	ctx, cancel := context.WithTimeout(r.Context(), g.cfg.RequestTimeout)
	defer cancel()
	if status, code := g.provider(ctx, a, aud, req["proof"], hostname, remoteIP); code != "" {
		fail(status, code)
		return
	}
	signed, claims, err := g.cfg.issue(g.now(), a, aud, origin, hostname)
	if err != nil {
		fail(503, "ISSUER_UNAVAILABLE")
		return
	}
	if claims.SingleUse || len(g.cfg.Profiles) > 0 {
		var code string
		if claims.SingleUse {
			code = g.replay.Reserve(ctx, req["proof"], claims.ID, time.Unix(claims.Expires, 0))
		} else {
			code = g.browser.Claim(ctx, req["proof"])
		}
		if ctx.Err() != nil {
			fail(504, "REQUEST_TIMEOUT")
			return
		}
		switch code {
		case "":
		case "PROOF_ALREADY_USED":
			g.Operation("proof.duplicate", "denied", nil)
			fail(409, code)
			return
		default:
			fail(503, "REPLAY_STORE_UNAVAILABLE")
			return
		}
	}
	var firebase *firebaseappcheck.ExchangeResult
	if adapter := g.firebase[app]; adapter != nil {
		firebaseContext, stop := context.WithTimeout(ctx, g.cfg.ProviderTimeout)
		firebase, err = adapter.Exchange(firebaseContext, claims.SingleUse)
		timeout := errors.Is(err, context.DeadlineExceeded) || errors.Is(firebaseContext.Err(), context.DeadlineExceeded)
		stop()
		if timeout {
			fail(504, "PROVIDER_TIMEOUT")
			return
		}
		if err != nil || firebase == nil {
			fail(502, "PROVIDER_ERROR")
			return
		}
	}
	if ctx.Err() != nil {
		fail(504, "REQUEST_TIMEOUT")
		return
	}
	response := map[string]any{"token": signed, "expireTimeMillis": claims.Expires * 1000, "singleUse": claims.SingleUse}
	if firebase != nil {
		response["firebaseAppCheck"] = map[string]any{"token": firebase.Token, "expireTimeMillis": firebase.ExpireTimeMillis}
	}
	g.emit("token.issue", 200, "", app, aud, false)
	respond(w, 200, response)
}

func verificationStatus(code string) int {
	switch code {
	case "":
		return 204
	case "TOKEN_MISSING", "TOKEN_INVALID", "TOKEN_TIME_INVALID", "TOKEN_EXPIRED", "TOKEN_NOT_AVAILABLE":
		return 401
	case "AUDIENCE_MISMATCH", "MODE_MISMATCH", "POLICY_DENIED":
		return 403
	case "REPLAY_STORE_UNAVAILABLE":
		return 503
	case "REQUEST_TIMEOUT":
		return 504
	default:
		return 500
	}
}

func (g *Gateway) forwardAuth(w http.ResponseWriter, r *http.Request, base string) {
	w.Header().Set("Cache-Control", "no-store")
	var app, aud string
	finish := func(status int, code string) {
		event := "token.verify"
		if status >= 400 && status < 500 {
			event = "forwardauth.denied"
		}
		g.emit(event, status, code, app, aud, false)
		if status == 204 || r.Method == http.MethodHead {
			w.WriteHeader(status)
			return
		}
		responseError(w, status, code)
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		finish(405, "METHOD_NOT_ALLOWED")
		return
	}
	expected := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, base), "/")
	if !identifier.MatchString(expected) {
		finish(400, "INVALID_AUDIENCE")
		return
	}
	if _, ok := g.cfg.audiences[expected]; !ok {
		finish(404, "AUDIENCE_NOT_FOUND")
		return
	}
	source, _ := g.source(r, true)
	if !g.verifyLimiter.allow(g.now(), source, g.cfg.VerifyLimit) {
		finish(429, "RATE_LIMITED")
		return
	}
	tokens := r.Header.Values(g.cfg.Server.VerifyHeader)
	ctx, cancel := context.WithTimeout(r.Context(), g.cfg.RequestTimeout)
	defer cancel()
	result := g.apiCredential(ctx, r, expected, tokens)
	if result.acceptedPolicy {
		app, aud = result.claims.AppID, result.claims.Audience
	}
	if result.code == "" {
		w.Header().Set("X-Attestation-Verified", "true")
		w.Header().Set("X-Attestation-App-ID", app)
	}
	finish(verificationStatus(result.code), result.code)
}

func (g *Gateway) IntrospectionHandler() http.Handler {
	return http.HandlerFunc(g.introspect)
}

func (g *Gateway) introspect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	i := g.cfg.Introspection
	if i == nil || r.URL.Path != g.cfg.Server.Subpath+"/api/v1/introspect" {
		respond(w, 404, map[string]string{"error": "invalid_request"})
		return
	}
	start := g.now()
	var identity, expected, app, aud string
	complete := func(status int, code string, inactive bool) {
		ev := g.emit("token.introspect", status, code, app, aud, inactive)
		fields := map[string]any{"httpStatus": status, "code": ev.Code, "durationMs": g.now().Sub(start).Milliseconds()}
		if identity != "" {
			fields["clientId"] = identity
			fields["expectedAudience"] = expected
		}
		g.Operation("token.introspect", ev.Result, fields)
	}
	fail := func(status int, code, message string) {
		complete(status, code, false)
		if r.Method == http.MethodHead {
			w.WriteHeader(status)
			return
		}
		respond(w, status, map[string]string{"error": message})
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(405, "METHOD_NOT_ALLOWED", "invalid_request")
		return
	}
	source := tcpIP(r).String()
	if !g.sourceLimiter.allow(start, source, *i.RateLimitIP) {
		fail(429, "RATE_LIMITED", "rate_limited")
		return
	}
	client, ok := i.authenticate(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="introspection"`)
		fail(401, "INVALID_CLIENT", "invalid_client")
		return
	}
	identity, expected = client.ID, client.Audience
	if !g.clientLimiter.allow(start, identity, *i.RateLimitClient) {
		fail(429, "RATE_LIMITED", "rate_limited")
		return
	}
	if !mediaType(r, "application/x-www-form-urlencoded") {
		fail(415, "UNSUPPORTED_CONTENT_TYPE", "invalid_request")
		return
	}
	body, code := requestBody(r)
	if code == "BODY_TOO_LARGE" {
		fail(413, code, "invalid_request")
		return
	}
	form, err := url.ParseQuery(string(body))
	if code != "" || err != nil || r.URL.RawQuery != "" || r.URL.ForceQuery || !validForm(form) {
		fail(400, "INVALID_REQUEST", "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), g.cfg.RequestTimeout)
	defer cancel()
	result := g.verifyAndConsume(ctx, form.Get("token"), expected)
	if result.acceptedPolicy {
		app, aud = result.claims.AppID, result.claims.Audience
	}
	switch verificationStatus(result.code) {
	case 204:
		claim := result.claims
		complete(200, "", false)
		respond(w, 200, map[string]any{"active": true, "sub": claim.AppID, "aud": claim.Audience, "iss": claim.Issuer,
			"iat": claim.Issued, "exp": claim.Expires, "token_type": "Bearer", "single_use": claim.SingleUse})
	case 401, 403:
		complete(200, result.code, true)
		respond(w, 200, map[string]bool{"active": false})
	case 503:
		fail(503, result.code, "temporarily_unavailable")
	case 504:
		fail(504, result.code, "server_error")
	default:
		fail(500, "INTERNAL_ERROR", "server_error")
	}
}

func validForm(form url.Values) bool {
	for k, v := range form {
		if len(v) != 1 || !utf8.ValidString(v[0]) || k != "token" && k != "token_type_hint" {
			return false
		}
	}
	return form.Get("token") != ""
}

const dummyClientSecret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func (i *IntrospectionConfig) authenticate(r *http.Request) (IntrospectionClient, bool) {
	id, secret, ok := r.BasicAuth()
	id, err1 := url.QueryUnescape(id)
	secret, err2 := url.QueryUnescape(secret)
	valid := ok && err1 == nil && err2 == nil && len(r.Header.Values("Authorization")) == 1 && len(secret) == 43
	if !valid {
		secret = dummyClientSecret
	}
	candidate := dummyClientSecret
	var matched IntrospectionClient
	for _, c := range i.Clients {
		if c.ID == id && *c.Enabled {
			candidate = c.secret
			matched = c
			break
		}
	}
	equal := subtle.ConstantTimeCompare([]byte(secret), []byte(candidate)) == 1
	return matched, valid && matched.ID != "" && equal
}

func (g *Gateway) provider(ctx context.Context, a Application, aud, proof, hostname, remoteIP string) (int, string) {
	app := a.ID
	providerContext, stop := context.WithTimeout(ctx, g.cfg.ProviderTimeout)
	evidence, err := g.providers[a.Provider].Verify(providerContext, turnstile.VerifyRequest{Token: proof, RemoteIP: remoteIP})
	timeout := errors.Is(err, context.DeadlineExceeded) || errors.Is(providerContext.Err(), context.DeadlineExceeded)
	stop()
	if timeout {
		g.emit("provider.verify", 504, "PROVIDER_TIMEOUT", app, aud, false)
		return 504, "PROVIDER_TIMEOUT"
	}
	if err != nil || evidence == nil {
		g.emit("provider.verify", 502, "PROVIDER_ERROR", app, aud, false)
		return 502, "PROVIDER_ERROR"
	}
	if !evidence.Success || !strings.EqualFold(evidence.Hostname, hostname) || evidence.Action != *a.Action {
		g.emit("provider.verify", 403, "PROOF_INVALID", app, aud, false)
		return 403, "PROOF_INVALID"
	}
	g.emit("provider.verify", 200, "", app, aud, false)
	return 200, ""
}
