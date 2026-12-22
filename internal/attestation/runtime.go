package attestation

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/michibiki-io/attestation-gateway/internal/audit"
	"github.com/michibiki-io/attestation-gateway/internal/auth"
	"github.com/michibiki-io/attestation-gateway/internal/firebaseappcheck"
	"github.com/michibiki-io/attestation-gateway/internal/turnstile"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

type firebaseIssuer struct {
	key           *rsa.PrivateKey
	email         string
	fetchToken    func(context.Context) (*oauth2.Token, error)
	http          *http.Client
	resource, app string
	ttlMillis     int64

	tokenMu    sync.Mutex
	token      *oauth2.Token
	refreshing chan struct{}
}

func (f *firebaseIssuer) accessToken(ctx context.Context) (*oauth2.Token, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f.tokenMu.Lock()
		if f.token.Valid() {
			token := f.token
			f.tokenMu.Unlock()
			return token, nil
		}
		if active := f.refreshing; active != nil {
			f.tokenMu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-active:
				continue
			}
		}
		active := make(chan struct{})
		f.refreshing = active
		f.tokenMu.Unlock()

		token, err := f.fetchToken(ctx)
		f.tokenMu.Lock()
		if err == nil && token.Valid() {
			f.token = token
		} else if err == nil {
			err = errors.New("Firebase OAuth returned an invalid token")
		}
		f.refreshing = nil
		close(active)
		f.tokenMu.Unlock()
		return token, err
	}
}

func (f *firebaseIssuer) Exchange(ctx context.Context, single bool) (*firebaseappcheck.ExchangeResult, error) {
	token, err := f.accessToken(ctx)
	if err != nil {
		return nil, err
	}
	adapter, err := firebaseappcheck.NewClient(f.http, oauth2.StaticTokenSource(token), f.key, f.email,
		f.resource, f.app, firebaseappcheck.CustomTokenOptions{TTLMillis: &f.ttlMillis}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return nil, err
	}
	return adapter.Exchange(ctx, single)
}

func (c *Config) adapters() (map[string]turnstile.Verifier, map[string]firebaseappcheck.Exchanger, error) {
	if c.standby {
		return nil, nil, nil
	}
	client := &http.Client{Timeout: c.ProviderTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	providers := make(map[string]turnstile.Verifier, len(c.Providers))
	for id, p := range c.Providers {
		adapter, err := turnstile.NewClient(client, p.secret, p.VerifyURL)
		if err != nil {
			return nil, nil, errors.New("Turnstile adapter initialization failed")
		}
		providers[id] = adapter
	}
	firebase := make(map[string]firebaseappcheck.Exchanger)
	for id, app := range c.apps {
		f := app.Firebase
		if f == nil {
			continue
		}
		credentials, err := readFile(f.ServiceAccountFile)
		if err != nil {
			return nil, nil, errors.New("Firebase service account file is unreadable")
		}
		normalized, account, err := auth.NormalizeJSON(credentials)
		if err != nil || account.Type != "service_account" || account.TokenURI != "https://oauth2.googleapis.com/token" {
			return nil, nil, errors.New("Firebase service account is invalid")
		}
		signingKey, err := auth.ParseRSAPrivateKey(account)
		if err != nil {
			return nil, nil, errors.New("Firebase service account key is invalid")
		}
		tokenSource, err := google.JWTConfigFromJSON(normalized, "https://www.googleapis.com/auth/firebase")
		if err != nil {
			return nil, nil, errors.New("Firebase OAuth configuration is invalid")
		}
		firebase[id] = &firebaseIssuer{
			key: signingKey, email: tokenSource.Email, http: client, resource: "projects/" + f.ProjectID + "/apps/" + f.AppID,
			app: f.AppID, ttlMillis: time.Duration(f.TTL).Milliseconds(),
			fetchToken: func(ctx context.Context) (*oauth2.Token, error) {
				// The JWT token source sends its POST without ctx. The shared HTTP
				// client's ProviderTimeout bounds the refresh, while waiters use their own contexts.
				ctx = context.WithValue(ctx, oauth2.HTTPClient, client)
				return tokenSource.TokenSource(ctx).Token()
			},
		}
	}
	return providers, firebase, nil
}

func Run(ctx context.Context, c *Config, store audit.DecisionStore, out io.Writer) error {
	providers, firebase, err := c.adapters()
	if err != nil {
		return err
	}
	replay := NewRedisStore(c)
	var replayStore ReplayStore
	if replay != nil {
		replayStore = replay
		defer replay.Close()
	}
	events := make(chan audit.Decision, 1024)
	var full, shutdownDrops atomic.Uint64
	var eventMu sync.Mutex
	closed := false
	var gateway *Gateway
	gateway, err = New(c, providers, firebase, replayStore, func(e audit.Decision) {
		eventMu.Lock()
		if closed {
			eventMu.Unlock()
			gateway.auditDrop("shutdown", shutdownDrops.Add(1))
			return
		}
		select {
		case events <- e:
			eventMu.Unlock()
		default:
			eventMu.Unlock()
			gateway.auditDrop("queue_full", full.Add(1))
		}
	}, out)
	if err != nil {
		return err
	}
	appListener, err := net.Listen("tcp", c.HTTPAddr)
	if err != nil {
		return errors.New("HTTP listener could not start")
	}
	defer appListener.Close()
	appServer := newServer(gateway.Handler(store), c.RequestTimeout)
	var tlsServer *http.Server
	var tlsListener net.Listener
	if i := c.Introspection; i != nil {
		tlsListener, err = net.Listen("tcp", i.TLS.Addr)
		if err != nil {
			return errors.New("introspection TLS listener could not start")
		}
		defer tlsListener.Close()
		tlsServer = newServer(gateway.IntrospectionHandler(), c.RequestTimeout)
		tlsServer.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{i.cert}}
	}
	workerCtx, stop := context.WithCancel(context.Background())
	defer stop()
	workerDone := make(chan struct{})
	shutdownAudit := make(chan time.Time, 1)
	go func() {
		defer close(workerDone)
		gateway.auditWorker(store, events, shutdownAudit, &shutdownDrops)
	}()
	if replay != nil {
		go replay.Monitor(workerCtx, gateway.Operation)
	}
	errs := make(chan error, 2)
	go func() { errs <- appServer.Serve(appListener) }()
	if tlsServer != nil {
		go func() { errs <- tlsServer.ServeTLS(tlsListener, "", "") }()
	}
	select {
	case <-ctx.Done():
	case err = <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			err = errors.New("gateway listener stopped unexpectedly")
		} else {
			err = nil
		}
	}
	done, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if tlsServer != nil {
		if e := tlsServer.Shutdown(done); e != nil {
			_ = tlsServer.Close()
			err = errors.Join(err, e)
		}
	}
	if e := appServer.Shutdown(done); e != nil {
		_ = appServer.Close()
		err = errors.Join(err, e)
	}
	stop()
	eventMu.Lock()
	closed = true
	shutdownAudit <- time.Now().Add(3 * time.Second)
	close(events)
	eventMu.Unlock()
	<-workerDone
	return err
}

func newServer(handler http.Handler, requestTimeout time.Duration) *http.Server {
	return &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: requestTimeout,
		WriteTimeout: requestTimeout + time.Second, IdleTimeout: 60 * time.Second, ErrorLog: slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)}
}

func (g *Gateway) auditDrop(reason string, total uint64) {
	g.Operation("audit.drop", "error", map[string]any{"reason": reason, "audit_dropped_total": total})
}

func (g *Gateway) auditWorker(store audit.DecisionStore, events <-chan audit.Decision, shutdown <-chan time.Time, shutdownDrops *atomic.Uint64) {
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	var failed, unknown uint64
	var deadline time.Time
	for {
		select {
		case deadline = <-shutdown:
			shutdown = nil
		default:
		}
		select {
		case deadline = <-shutdown:
			shutdown = nil
		case event, ok := <-events:
			if !ok {
				return
			}
			// A close may have become observable between the two selects.
			select {
			case deadline = <-shutdown:
				shutdown = nil
			default:
			}
			limit := time.Now().Add(2 * time.Second)
			if !deadline.IsZero() {
				if !time.Now().Before(deadline) {
					g.auditDrop("shutdown", shutdownDrops.Add(uint64(len(events))+1))
					return
				}
				if deadline.Before(limit) {
					limit = deadline
				}
			}
			request, cancel := context.WithDeadline(context.Background(), limit)
			err := store.AppendDecision(request, event)
			timedOut := request.Err() != nil
			cancel()
			if err != nil {
				if timedOut {
					unknown++
					g.auditDrop("write_unknown", unknown)
				} else {
					failed++
					g.auditDrop("write_failed", failed)
				}
			}
		case <-prune.C:
			request, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			err := store.PruneDecisions(request, g.now().AddDate(0, 0, -g.cfg.AuditRetention))
			cancel()
			if err != nil {
				g.Operation("audit.prune", "error", nil)
			}
		}
	}
}
