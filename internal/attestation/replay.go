package attestation

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

type ReplayStore interface {
	Reserve(context.Context, string, string, time.Time) string
	Consume(context.Context, string) string
	Available() bool
}

type RedisStore struct {
	client   *redis.Client
	prefix   string
	pingOK   atomic.Bool
	proofTTL time.Duration
}

func NewRedisStore(c *Config) *RedisStore {
	if !c.usesRedis {
		return nil
	}
	cfg := c.Redis
	options := &redis.Options{Addr: cfg.Addr, Username: cfg.Username, Password: cfg.password, DB: cfg.DB,
		MaxRetries: -1, DialerRetries: 1, DialTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second,
		WriteTimeout: 2 * time.Second, PoolTimeout: 2 * time.Second, ContextTimeoutEnabled: true,
		DisableIdentity: true}
	if cfg.TLS {
		host, _, _ := net.SplitHostPort(cfg.Addr)
		options.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	}
	proofTTL := 5 * time.Minute
	if len(c.Profiles) > 0 {
		// Cover the provider window plus clock skew and in-flight verification.
		proofTTL += time.Minute
	}
	return &RedisStore{client: redis.NewClient(options), prefix: cfg.KeyPrefix, proofTTL: proofTTL}
}

func (s *RedisStore) Available() bool { return s.pingOK.Load() }

func (s *RedisStore) Close() error { return s.client.Close() }

func (s *RedisStore) Monitor(ctx context.Context, emit func(string, string, map[string]any)) {
	ping := func() {
		request, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := s.client.Ping(request).Err()
		cancel()
		s.pingOK.Store(err == nil)
		result := "success"
		if err != nil {
			result = "error"
		}
		emit("redis.ping", result, nil)
	}
	ping()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			ping()
		}
	}
}

func (s *RedisStore) Reserve(ctx context.Context, proof, id string, expiry time.Time) string {
	if code := s.Claim(ctx, proof); code != "" {
		return code
	}
	return s.create(ctx, ":pending:"+id, 1, expiry)
}

func (s *RedisStore) Claim(ctx context.Context, proof string) string {
	if !s.Available() {
		return unavailable
	}
	sum := sha256.Sum256([]byte(proof))
	proofKey := s.prefix + ":proof:turnstile:" + hex.EncodeToString(sum[:])
	request, cancel := context.WithTimeout(ctx, 2*time.Second)
	ok, err := s.client.SetNX(request, proofKey, "1", s.proofTTL).Result()
	cancel()
	if err != nil {
		return "REPLAY_STORE_UNAVAILABLE"
	}
	if !ok {
		return "PROOF_ALREADY_USED"
	}
	return ""
}

func (s *RedisStore) create(ctx context.Context, key string, n int, expiry time.Time) string {
	if !s.Available() {
		return unavailable
	}
	ms := time.Until(expiry).Milliseconds()
	if ms < 1 {
		return "REPLAY_STORE_UNAVAILABLE"
	}
	request, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	v, err := s.client.Do(request, "SET", s.prefix+key, n, "NX", "PX", ms).Text()
	if err != nil || v != "OK" {
		return "REPLAY_STORE_UNAVAILABLE"
	}
	return ""
}

func (s *RedisStore) Consume(ctx context.Context, id string) string {
	return s.use(ctx, ":pending:"+id, 1, true)
}

const unavailable = "REPLAY_STORE_UNAVAILABLE"

type browserStore interface {
	Claim(context.Context, string) string
	create(context.Context, string, int, time.Time) string
	use(context.Context, string, int, bool) string
}

const remainingScript = `
local val=redis.call('GET',KEYS[1])
if not val or val=='0' then return 0 end
if not string.match(val,'^[1-9]%d*$') or tonumber(val)>tonumber(ARGV[1]) or redis.call('PTTL',KEYS[1])<=0 then return -1 end
if ARGV[2]=='1' then redis.call('DECR',KEYS[1]) end
return 1`

func (s *RedisStore) use(ctx context.Context, key string, n int, consume bool) string {
	if !s.Available() {
		return unavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	key = s.prefix + key
	if n == 1 && consume {
		v, err := s.client.GetDel(ctx, key).Result()
		if errors.Is(err, redis.Nil) {
			return "TOKEN_NOT_AVAILABLE"
		}
		if err != nil || v != "1" {
			return unavailable
		}
		return ""
	}
	v, err := s.client.Eval(ctx, remainingScript, []string{key}, n, consume).Int()
	if err != nil || v < 0 {
		return unavailable
	}
	if v == 0 {
		return "TOKEN_NOT_AVAILABLE"
	}
	return ""
}

func (c *Config) rightKey(id, aud string) string {
	scope := sha256.Sum256([]byte(c.Token.Issuer))
	return ":v2:{" + hex.EncodeToString(scope[:]) + ":" + id + "}:" + aud
}

// Empty profile denotes the shared legacy ForwardAuth/introspection credential.
func (g *Gateway) right(ctx context.Context, id, aud, profile string, consume bool) string {
	if ctx.Err() != nil {
		return "REQUEST_TIMEOUT"
	}
	finite, known := g.cfg.audiences[aud]
	if !known {
		return "POLICY_DENIED"
	}
	if !finite {
		return ""
	}
	var code string
	if profile == "" {
		if !consume {
			return "POLICY_DENIED"
		}
		code = g.replay.Consume(ctx, id)
	} else {
		code = g.browser.use(ctx, g.cfg.rightKey(id, aud), g.cfg.Audiences[aud].uses, consume)
	}
	result := "success"
	switch code {
	case "TOKEN_NOT_AVAILABLE":
		result = "denied"
	case unavailable:
		result = "error"
	}
	event := "token.consume"
	if !consume {
		event = "token.check"
	}
	g.Operation(event, result, nil)
	if ctx.Err() != nil {
		return "REQUEST_TIMEOUT"
	}
	return code
}
