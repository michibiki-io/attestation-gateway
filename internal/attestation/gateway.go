package attestation

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/michibiki-io/attestation-gateway/internal/audit"
	"github.com/michibiki-io/attestation-gateway/internal/firebaseappcheck"
	"github.com/michibiki-io/attestation-gateway/internal/turnstile"
)

type Gateway struct {
	browser browserStore
	slots   chan struct{}
	tickets limiter

	cfg                                                          *Config
	providers                                                    map[string]turnstile.Verifier
	firebase                                                     map[string]firebaseappcheck.Exchanger
	replay                                                       ReplayStore
	record                                                       func(audit.Decision)
	ops                                                          io.Writer
	opsMu                                                        sync.Mutex
	instance                                                     string
	now                                                          func() time.Time
	exchangeLimiter, verifyLimiter, sourceLimiter, clientLimiter limiter
}

func New(c *Config, providers map[string]turnstile.Verifier, firebase map[string]firebaseappcheck.Exchanger, replay ReplayStore, record func(audit.Decision), out io.Writer) (*Gateway, error) {
	if c.usesRedis && replay == nil {
		return nil, errors.New("missing Redis replay store")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	store, _ := replay.(browserStore)
	if len(c.Profiles) > 0 && store == nil {
		return nil, errors.New("missing issuance store")
	}
	return &Gateway{browser: store, slots: make(chan struct{}, 128), cfg: c, providers: providers, firebase: firebase, replay: replay, record: record,
		ops: out, instance: hex.EncodeToString(id[:]), now: time.Now}, nil
}

func (g *Gateway) Operation(event, result string, fields map[string]any) {
	row := map[string]any{"time": g.now().UTC().Format(time.RFC3339), "instance": g.instance, "event": event, "result": result}
	for k, v := range fields {
		row[k] = v
	}
	g.opsMu.Lock()
	defer g.opsMu.Unlock()
	_ = json.NewEncoder(g.ops).Encode(row)
}

func (g *Gateway) emit(event string, status int, code, app, aud string, inactive bool) audit.Decision {
	ev := audit.Decision{Time: g.now().UTC().Truncate(time.Second), Event: event, HTTPStatus: status, Result: "success"}
	if status >= 500 {
		ev.Result = "error"
	} else if status >= 400 || inactive {
		ev.Result = "denied"
	}
	if code != "" {
		ev.Code = &code
	}
	if app != "" {
		ev.AppID = &app
	}
	if aud != "" {
		ev.Audience = &aud
	}
	if g.record != nil {
		g.record(ev)
	}
	return ev
}

type limiter struct {
	mu     sync.Mutex
	window int64
	keys   map[string]int
}

func (l *limiter) allow(now time.Time, key string, limit int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	window := now.Unix() / 60
	if l.keys == nil || window != l.window {
		l.window = window
		l.keys = make(map[string]int)
	}
	if l.keys[key] >= limit {
		return false
	}
	l.keys[key]++
	return true
}

func tcpIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	ip, _ := netip.ParseAddr(host)
	return ip.Unmap()
}

func respond(w http.ResponseWriter, status int, body any) {
	if body != nil {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	if body != nil {
		_ = json.NewEncoder(w).Encode(body)
	}
}

func responseError(w http.ResponseWriter, status int, code string) {
	respond(w, status, map[string]any{"error": map[string]string{"code": code}})
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	route := g.cfg.Server.Subpath + "/api/v1/"
	challenge := g.cfg.Server.Subpath + "/challenge/"
	if len(g.cfg.Profiles) > 0 && (strings.HasPrefix(r.URL.Path, challenge) || strings.HasPrefix(r.URL.Path, route)) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.RawPath != "" {
			responseError(w, 400, "INVALID_REQUEST")
			return
		}
		select {
		case g.slots <- struct{}{}:
			defer func() { <-g.slots }()
		default:
			responseError(w, 503, "BUSY")
			return
		}
	}
	switch {
	case len(g.cfg.Profiles) > 0 && strings.HasPrefix(r.URL.Path, challenge):
		g.challenge(w, r, strings.TrimPrefix(r.URL.Path, challenge))
	case len(g.cfg.Profiles) > 0 && strings.HasPrefix(r.URL.Path, route+"authorize/"):
		g.document(w, r, strings.TrimPrefix(r.URL.Path, route+"authorize/"))
	case r.URL.Path == route+"exchange":
		g.exchange(w, r)
	case r.URL.Path == route+"verify" || len(r.URL.Path) > len(route+"verify") && r.URL.Path[:len(route+"verify/")] == route+"verify/":
		g.forwardAuth(w, r, route+"verify")
	case r.Method == http.MethodGet && r.URL.Path == g.cfg.HealthPath:
		respond(w, 200, map[string]string{"status": "ok"})
	case r.Method == http.MethodGet && r.URL.Path == g.cfg.ReadyPath:
		if g.cfg.standby {
			respond(w, 200, map[string]string{"status": "ready", "mode": "standby"})
			return
		}
		if len(g.cfg.Profiles) > 0 && !g.cfg.allSingleUse && !g.replay.Available() {
			g.Operation("readiness", "degraded", map[string]any{"redisAvailable": false})
			respond(w, 200, map[string]string{"status": "degraded", "mode": "active"})
			return
		}
		if g.cfg.allSingleUse && !g.replay.Available() {
			respond(w, 503, map[string]string{"status": "unavailable", "mode": "active"})
			return
		}
		respond(w, 200, map[string]string{"status": "ready", "mode": "active"})
	default:
		http.NotFound(w, r)
	}
}
