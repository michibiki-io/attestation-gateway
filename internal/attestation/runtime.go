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
	"sync/atomic"
	"time"

	"github.com/michibiki-io/attestation-gateway/internal/audit"
	"github.com/michibiki-io/attestation-gateway/internal/auth"
	"github.com/michibiki-io/attestation-gateway/internal/firebaseappcheck"
	"github.com/michibiki-io/attestation-gateway/internal/turnstile"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	oauthjwt "golang.org/x/oauth2/jwt"
)

type firebaseIssuer struct {
	key           *rsa.PrivateKey
	oauth         *oauthjwt.Config
	http          *http.Client
	resource, app string
	ttlMillis     int64
}

func (f *firebaseIssuer) Exchange(ctx context.Context, single bool) (*firebaseappcheck.ExchangeResult, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, f.http)
	adapter, err := firebaseappcheck.NewClient(f.http, f.oauth.TokenSource(ctx), f.key, f.oauth.Email,
		f.resource, f.app, firebaseappcheck.CustomTokenOptions{TTLMillis: &f.ttlMillis}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return nil, err
	}
	return adapter.Exchange(ctx, single)
}

func (c *Config) adapters() (map[string]turnstile.Verifier, map[string]firebaseappcheck.Exchanger, error) {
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
		firebase[id] = &firebaseIssuer{key: signingKey, oauth: tokenSource, http: client, resource: "projects/" + f.ProjectID + "/apps/" + f.AppID,
			app: f.AppID, ttlMillis: time.Duration(f.TTL).Milliseconds()}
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
	var full atomic.Uint64
	var gateway *Gateway
	gateway, err = New(c, providers, firebase, replayStore, func(e audit.Decision) {
		select {
		case events <- e:
		default:
			gateway.Operation("audit.drop", "error", map[string]any{"reason": "queue_full", "audit_dropped_total": full.Add(1)})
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
	go func() {
		defer close(workerDone)
		gateway.auditWorker(workerCtx, store, events)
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
	<-workerDone
	return err
}

func newServer(handler http.Handler, requestTimeout time.Duration) *http.Server {
	return &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: requestTimeout,
		WriteTimeout: requestTimeout + time.Second, IdleTimeout: 60 * time.Second, ErrorLog: slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)}
}

func (g *Gateway) auditWorker(ctx context.Context, store audit.DecisionStore, events <-chan audit.Decision) {
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	var failed, unknown uint64
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-events:
			request, cancel := context.WithTimeout(ctx, 2*time.Second)
			err := store.AppendDecision(request, event)
			timedOut := request.Err() != nil
			cancel()
			if err != nil {
				if timedOut {
					unknown++
					g.Operation("audit.drop", "error", map[string]any{"reason": "write_unknown", "audit_dropped_total": unknown})
				} else {
					failed++
					g.Operation("audit.drop", "error", map[string]any{"reason": "write_failed", "audit_dropped_total": failed})
				}
			}
		case <-prune.C:
			request, cancel := context.WithTimeout(ctx, 2*time.Second)
			err := store.PruneDecisions(request, g.now().AddDate(0, 0, -g.cfg.AuditRetention))
			cancel()
			if err != nil {
				g.Operation("audit.prune", "error", nil)
			}
		}
	}
}
