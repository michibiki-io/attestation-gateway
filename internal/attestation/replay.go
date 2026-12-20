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
	client *redis.Client
	prefix string
	pingOK atomic.Bool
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
	return &RedisStore{client: redis.NewClient(options), prefix: cfg.KeyPrefix}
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
	if !s.Available() {
		return "REPLAY_STORE_UNAVAILABLE"
	}
	sum := sha256.Sum256([]byte(proof))
	proofKey := s.prefix + ":proof:turnstile:" + hex.EncodeToString(sum[:])
	request, cancel := context.WithTimeout(ctx, 2*time.Second)
	ok, err := s.client.SetNX(request, proofKey, "1", 300*time.Second).Result()
	cancel()
	if err != nil {
		return "REPLAY_STORE_UNAVAILABLE"
	}
	if !ok {
		return "PROOF_ALREADY_USED"
	}
	ms := time.Until(expiry).Milliseconds()
	if ms < 1 {
		return "REPLAY_STORE_UNAVAILABLE"
	}
	request, cancel = context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	v, err := s.client.Do(request, "SET", s.prefix+":pending:"+id, "1", "NX", "PX", ms).Text()
	if err != nil || v != "OK" {
		return "REPLAY_STORE_UNAVAILABLE"
	}
	return ""
}

func (s *RedisStore) Consume(ctx context.Context, id string) string {
	if !s.Available() {
		return "REPLAY_STORE_UNAVAILABLE"
	}
	request, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	v, err := s.client.GetDel(request, s.prefix+":pending:"+id).Result()
	if errors.Is(err, redis.Nil) {
		return "TOKEN_NOT_AVAILABLE"
	}
	if err != nil || v != "1" {
		return "REPLAY_STORE_UNAVAILABLE"
	}
	return ""
}
