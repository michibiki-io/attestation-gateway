package attestation

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michibiki-io/attestation-gateway/internal/audit"
	"golang.org/x/oauth2"
)

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFirebaseIssuerReusesOAuthToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var tokenCalls, appCalls int
	client := &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "Bearer fixture-access" {
			t.Fatal("missing adapter credential")
		}
		appCalls++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"token":"fixture-appcheck","ttl":"1800s"}`)), Header: make(http.Header)}, nil
	})}
	f := &firebaseIssuer{key: key, email: "fixture@example.test", http: client, resource: "projects/fixture/apps/example", app: "example",
		fetchToken: func(context.Context) (*oauth2.Token, error) {
			tokenCalls++
			return &oauth2.Token{AccessToken: "fixture-access", Expiry: time.Now().Add(time.Hour)}, nil
		}}
	for range 2 {
		result, err := f.Exchange(t.Context(), false)
		if err != nil || result.Token != "fixture-appcheck" {
			t.Fatalf("adapter exchange failed: %v", err)
		}
	}
	if tokenCalls != 1 || appCalls != 2 {
		t.Fatalf("got %d OAuth calls and %d adapter calls", tokenCalls, appCalls)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = f.Exchange(cancelled, false); err == nil {
		t.Fatal("adapter accepted a cancelled request")
	}
}

type decisionRecorder struct {
	values []audit.Decision
}

func (d *decisionRecorder) AppendDecision(_ context.Context, e audit.Decision) error {
	d.values = append(d.values, e)
	return nil
}

func (*decisionRecorder) Decisions(context.Context, audit.DecisionFilter) ([]audit.Decision, error) {
	return nil, nil
}
func (*decisionRecorder) DecisionCounts(context.Context, audit.DecisionFilter) (map[string]map[string]int64, error) {
	return nil, nil
}
func (*decisionRecorder) PruneDecisions(context.Context, time.Time) error { return nil }

func TestAuditShutdownRecordsOrReportsPendingDecisions(t *testing.T) {
	cfg := fromEnv(t, testEnv(t))
	for _, tc := range []struct {
		name            string
		wait            time.Duration
		stored, dropped int
	}{
		{"drained", time.Second, 2, 0},
		{"deadline exhausted", -time.Second, 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			g, err := New(cfg, nil, nil, nil, nil, &logs)
			if err != nil {
				t.Fatal(err)
			}
			store := &decisionRecorder{}
			queue := make(chan audit.Decision, 2)
			queue <- audit.Decision{Event: "token.issue"}
			queue <- audit.Decision{Event: "token.verify"}
			deadline := make(chan time.Time, 1)
			deadline <- time.Now().Add(tc.wait)
			close(queue)
			var dropped atomic.Uint64
			g.auditWorker(store, queue, deadline, &dropped)
			if len(store.values) != tc.stored || int(dropped.Load()) != tc.dropped {
				t.Fatalf("stored %d, reported dropped %d", len(store.values), dropped.Load())
			}
			if tc.dropped > 0 && !strings.Contains(logs.String(), fmt.Sprintf(`"audit_dropped_total":%d`, tc.dropped)) {
				t.Fatal("missing shutdown drop counter")
			}
		})
	}
}
