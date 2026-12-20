package attestation

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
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

func TestFirebaseOAuthSharedRefresh(t *testing.T) {
	for _, failFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("first refresh fails=%t", failFirst), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			started, release := make(chan struct{}), make(chan struct{})
			upstreamErr := errors.New("OAuth endpoint unavailable")
			wantToken := &oauth2.Token{AccessToken: "fixture-access", Expiry: time.Now().Add(time.Hour)}
			var calls atomic.Int32
			f := &firebaseIssuer{fetchToken: func(ctx context.Context) (*oauth2.Token, error) {
				if calls.Add(1) == 1 {
					close(started)
					select {
					case <-release:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					if failFirst {
						return nil, upstreamErr
					}
				}
				return wantToken, nil
			}}
			leader := make(chan error, 1)
			go func() {
				_, err := f.accessToken(ctx)
				leader <- err
			}()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("OAuth refresh did not start")
			}
			const waiters = 8
			results := make(chan error, waiters)
			for range waiters {
				go func() {
					token, err := f.accessToken(ctx)
					if err == nil && token != wantToken {
						err = errors.New("waiter did not receive the shared OAuth token")
					}
					results <- err
				}()
			}
			short, stop := context.WithTimeout(ctx, 20*time.Millisecond)
			defer stop()
			if _, err := f.accessToken(short); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("waiter ignored its deadline: %v", err)
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("got %d upstream requests during the first refresh, want 1", got)
			}
			close(release)
			wantCalls := int32(1)
			var wantErr error
			if failFirst {
				wantCalls, wantErr = 2, upstreamErr
			}
			if err := <-leader; !errors.Is(err, wantErr) {
				t.Fatalf("first refresh returned %v, want %v", err, wantErr)
			}
			for range waiters {
				if err := <-results; err != nil {
					t.Fatal(err)
				}
			}
			if got := calls.Load(); got != wantCalls {
				t.Fatalf("got %d upstream requests, want %d", got, wantCalls)
			}
		})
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
