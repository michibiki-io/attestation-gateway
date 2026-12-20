package attestation

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michibiki-io/attestation-gateway/internal/adminui"
	"github.com/michibiki-io/attestation-gateway/internal/audit"
)

func (g *Gateway) Handler(store audit.DecisionStore) http.Handler {
	r := gin.New()
	r.Use(gin.CustomRecoveryWithWriter(nil, func(c *gin.Context, _ any) {
		c.Abort()
		responseError(c.Writer, 500, "INTERNAL_ERROR")
	}))
	r.RedirectTrailingSlash = false
	r.RedirectFixedPath = false
	admin := g.cfg.Server.Subpath + "/admin"
	r.NoRoute(func(c *gin.Context) {
		if c.Request.URL.Path == admin || strings.HasPrefix(c.Request.URL.Path, admin+"/") {
			g.manage(c.Writer, c.Request, admin, store)
			return
		}
		g.ServeHTTP(c.Writer, c.Request)
	})
	return r
}

func (g *Gateway) manage(w http.ResponseWriter, r *http.Request, base string, store audit.DecisionStore) {
	w.Header().Set("Cache-Control", "no-store")
	var identity *string
	finish := func(status int, code string) {
		g.Operation("admin.access", accessResult(status), map[string]any{"path": adminPath(r.URL.Path, base), "httpStatus": status, "identity": identity})
		if status >= 400 {
			if r.Method == http.MethodHead {
				w.WriteHeader(status)
				return
			}
			responseError(w, status, code)
		}
	}
	if !g.cfg.AdminEnabled {
		finish(404, "ADMIN_DISABLED")
		return
	}
	if !allowedIP(tcpIP(r), g.cfg.AdminProxies) {
		finish(403, "ADMIN_SOURCE_DENIED")
		return
	}
	if g.cfg.AdminMode == "header" {
		v := r.Header.Values(g.cfg.AdminHeader)
		if len(v) != 1 || strings.TrimSpace(v[0]) == "" || strings.Contains(v[0], ",") {
			finish(401, "ADMIN_IDENTITY_INVALID")
			return
		}
		user := strings.TrimSpace(v[0])
		identity = &user
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		finish(405, "METHOD_NOT_ALLOWED")
		return
	}
	isEvents := r.URL.Path == base+"/api/v1/events"
	isStats := r.URL.Path == base+"/api/v1/stats"
	if !isEvents && !isStats {
		if r.URL.Path == base || strings.HasPrefix(r.URL.Path, base+"/api/") {
			finish(404, "NOT_FOUND")
			return
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			finish(400, "INVALID_REQUEST")
			return
		}
		status := &adminResponse{ResponseWriter: w, status: 200}
		adminui.ServeDashboard(status, r, base)
		g.Operation("admin.access", accessResult(status.status), map[string]any{"path": adminPath(r.URL.Path, base), "httpStatus": status.status, "identity": identity})
		return
	}
	filter, err := auditFilter(r, isEvents)
	if err != nil {
		finish(400, "INVALID_REQUEST")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), g.cfg.RequestTimeout)
	defer cancel()
	if isEvents {
		events, err := store.Decisions(ctx, filter)
		if err != nil {
			finish(503, "AUDIT_UNAVAILABLE")
			return
		}
		var next *string
		if len(events) > filter.Limit {
			events = events[:filter.Limit]
			value := strconv.FormatInt(events[len(events)-1].ID, 10)
			next = &value
		}
		type row struct {
			ID   string `json:"id"`
			Time string `json:"time"`
			audit.Decision
		}
		items := make([]row, 0, len(events))
		for _, e := range events {
			items = append(items, row{ID: strconv.FormatInt(e.ID, 10), Time: e.Time.Format(utcSeconds), Decision: e})
		}
		finish(200, "")
		respond(w, 200, map[string]any{"items": items, "nextBeforeId": next})
		return
	}
	counts, err := store.DecisionCounts(ctx, filter)
	if err != nil {
		finish(503, "AUDIT_UNAVAILABLE")
		return
	}
	finish(200, "")
	respond(w, 200, map[string]any{"from": filter.From.Format(utcSeconds), "to": filter.To.Format(utcSeconds), "counts": counts})
}

type adminResponse struct {
	http.ResponseWriter
	status int
}

func (r *adminResponse) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func adminPath(path, base string) string {
	switch path {
	case base, base + "/", base + "/api/v1/events", base + "/api/v1/stats":
		return path
	default:
		return base + "/"
	}
}

func accessResult(status int) string {
	if status >= 500 {
		return "error"
	}
	if status >= 400 {
		return "denied"
	}
	return "success"
}

const utcSeconds = "2006-01-02T15:04:05Z"

func auditFilter(r *http.Request, events bool) (audit.DecisionFilter, error) {
	filter := audit.DecisionFilter{Limit: 50}
	form, err := url.ParseQuery(r.URL.RawQuery)
	invalid := errors.New("invalid audit query")
	if err != nil {
		return filter, invalid
	}
	for key, values := range form {
		if len(values) != 1 || values[0] == "" {
			return filter, invalid
		}
		value := values[0]
		switch key {
		case "from", "to":
			t, e := time.Parse(utcSeconds, value)
			if e != nil || t.Format(utcSeconds) != value {
				return filter, invalid
			}
			if key == "from" {
				filter.From = t
			} else {
				filter.To = t
			}
		case "event":
			if !slices.Contains(audit.DecisionEvents[:], value) {
				return filter, invalid
			}
			filter.Event = value
		case "result":
			if !slices.Contains(audit.DecisionResults[:], value) {
				return filter, invalid
			}
			filter.Result = value
		case "appId", "audience":
			if !identifier.MatchString(value) {
				return filter, invalid
			}
			if key == "appId" {
				filter.AppID = value
			} else {
				filter.Audience = value
			}
		case "code":
			if !slices.Contains(auditCodes, value) {
				return filter, invalid
			}
			filter.Code = value
		case "limit", "beforeId":
			if !events || strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
				return filter, invalid
			}
			n, e := strconv.ParseInt(value, 10, 64)
			if e != nil || n < 1 || key == "limit" && n > 200 {
				return filter, invalid
			}
			if key == "limit" {
				filter.Limit = int(n)
			} else {
				filter.BeforeID = n
			}
		default:
			return filter, invalid
		}
	}
	if filter.From.IsZero() || filter.To.IsZero() || !filter.To.After(filter.From) || filter.To.Sub(filter.From) > 31*24*time.Hour {
		return filter, invalid
	}
	return filter, nil
}

var auditCodes = []string{
	"METHOD_NOT_ALLOWED", "ORIGIN_DENIED", "PREFLIGHT_DENIED", "RATE_LIMITED", "UNSUPPORTED_CONTENT_TYPE", "BODY_TOO_LARGE",
	"INVALID_REQUEST", "POLICY_DENIED", "PROVIDER_TIMEOUT", "PROVIDER_ERROR", "PROOF_INVALID", "ISSUER_UNAVAILABLE",
	"PROOF_ALREADY_USED", "REPLAY_STORE_UNAVAILABLE", "REQUEST_TIMEOUT", "INTERNAL_ERROR", "INVALID_AUDIENCE",
	"AUDIENCE_NOT_FOUND", "TOKEN_MISSING", "TOKEN_INVALID", "TOKEN_TIME_INVALID", "TOKEN_EXPIRED", "AUDIENCE_MISMATCH",
	"MODE_MISMATCH", "TOKEN_NOT_AVAILABLE", "INVALID_CLIENT",
}
