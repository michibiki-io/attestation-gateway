package attestation

import (
	"context"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var page = template.Must(template.New("challenge").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Browser verification</title>
<h1>Browser verification</h1><p>Enable cookies to continue.</p>
<noscript>JavaScript is required.</noscript>
<form hidden method="post" action="{{.Path}}/complete">
<input type="hidden" name="ticket" value="{{.Ticket}}">
<div class="cf-turnstile" data-sitekey="{{.Key}}" data-action="{{.Action}}" data-callback="ready"></div>
<button disabled>Continue</button></form>
<script src="{{.Path}}/bootstrap.js"></script>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" defer></script></html>`))

const bootstrap = `document.querySelector("form").hidden=false;
window.ready=function(){document.querySelector("button").disabled=false};`

func (g *Gateway) challenge(w http.ResponseWriter, r *http.Request, path string) {
	id, part, slash := strings.Cut(path, "/")
	p, ok := g.cfg.Profiles[id]
	// Only these three public paths exist for each registered profile.
	method := "GET"
	switch {
	case !ok:
		http.NotFound(w, r)
		return
	case !slash, part == "bootstrap.js":
	case part == "complete":
		method = "POST"
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		responseError(w, 405, "METHOD_NOT_ALLOWED")
		return
	}
	hostOrigin, _, valid := g.cfg.origin("https://" + r.Host)
	if !valid || g.cfg.destination(r) != p.Origin || hostOrigin != p.Origin || r.URL.RawQuery != "" || r.URL.ForceQuery {
		responseError(w, 403, "POLICY_DENIED")
		return
	}
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	if part == "bootstrap.js" {
		h.Set("Content-Type", "application/javascript")
		w.WriteHeader(200)
		w.Write([]byte(bootstrap))
		return
	}
	source, remote := g.source(r, false)
	ctx, cancel := context.WithTimeout(r.Context(), g.cfg.RequestTimeout)
	defer cancel()
	fail := func(status int, code string) {
		if ctx.Err() != nil {
			status, code = 504, "REQUEST_TIMEOUT"
		}
		g.emit("token.issue", status, code, p.AppID, "", false)
		responseError(w, status, code)
	}
	now := g.now()
	if !g.tickets.allow(now, id+"/"+source, g.cfg.ExchangeLimit) || !g.tickets.allow(now, id, g.cfg.ExchangeLimit*10) {
		fail(429, "RATE_LIMITED")
		return
	}
	app := g.cfg.apps[p.AppID]
	if part == "" {
		raw, t := g.mint(id, ticketType)
		if raw == "" || g.browser.create(ctx, ":v2:ticket:"+t.ID, 1, time.Unix(t.Expires, 0)) != "" || ctx.Err() != nil {
			fail(503, unavailable)
			return
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		_ = page.Execute(w, map[string]string{"Path": r.URL.Path, "Ticket": raw, "Key": app.SiteKey, "Action": *app.Action})
		return
	}
	if !navigation(r) || !sameOrigin(r, p, "POST") {
		fail(403, "POLICY_DENIED")
		return
	}
	if !mediaType(r, "application/x-www-form-urlencoded") {
		fail(415, "UNSUPPORTED_CONTENT_TYPE")
		return
	}
	body, code := requestBody(r)
	if code == "BODY_TOO_LARGE" {
		fail(413, code)
		return
	}
	if code != "" {
		fail(400, code)
		return
	}
	form, err := url.ParseQuery(string(body))
	proof := form.Get("cf-turnstile-response")
	if err != nil || len(form) != 2 || len(form["ticket"]) != 1 || len(form["cf-turnstile-response"]) != 1 || strings.TrimSpace(proof) == "" || len(proof) > 2048 {
		fail(400, "INVALID_REQUEST")
		return
	}
	t, valid := g.credential(form.Get("ticket"), id, ticketType)
	if !valid {
		fail(401, "TOKEN_INVALID")
		return
	}
	if code := g.browser.use(ctx, ":v2:ticket:"+t.ID, 1, true); code != "" {
		fail(verificationStatus(code), code)
		return
	}
	_, host, _ := g.cfg.origin(p.Origin)
	if status, code := g.provider(ctx, app, "", proof, host, remote); code != "" {
		if status == 502 {
			status = 503
		}
		fail(status, code)
		return
	}
	if code := g.browser.Claim(ctx, proof); code != "" {
		if code == "PROOF_ALREADY_USED" {
			fail(409, code)
		} else {
			fail(503, code)
		}
		return
	}
	raw, b := g.mint(id, cookieType)
	if raw == "" {
		fail(503, "ISSUER_UNAVAILABLE")
		return
	}
	expiry := time.Unix(b.Expires, 0)
	for i, aud := range b.Aud {
		if b.Caps[i] > 0 && g.browser.create(ctx, g.cfg.rightKey(b.ID, aud), b.Caps[i], expiry) != "" {
			fail(503, unavailable)
			return
		}
	}
	age := int(expiry.Sub(g.now()) / time.Second)
	if ctx.Err() != nil || age < 1 || g.now().Unix() >= t.Expires {
		fail(503, "ISSUER_UNAVAILABLE")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName(id), Value: raw, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: age})
	h.Set("Location", p.Return)
	g.emit("token.issue", 303, "", app.ID, "", false)
	w.WriteHeader(303)
}
