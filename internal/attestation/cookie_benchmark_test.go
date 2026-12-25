package attestation

import (
	"context"
	"fmt"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

type commandCounter struct {
	redis.Hook
	count atomic.Int64
}

func (h *commandCounter) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *commandCounter) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (h *commandCounter) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error { h.count.Add(1); return next(ctx, cmd) }
}

// Benchmark the successful ForwardAuth path. Prepare fresh finite credentials outside timing.
func BenchmarkAuthorization(b *testing.B) {
	addr := os.Getenv("ATTESTATION_INTEGRATION_REDIS")
	if addr == "" {
		b.Skip("set ATTESTATION_INTEGRATION_REDIS")
	}
	for _, aud := range []string{"legacy", "once", "read", "send", "edit"} {
		b.Run(aud, func(b *testing.B) {
			e := cookieEnv(b)
			e["REDIS_ADDR"] = addr
			e["RATE_LIMIT_VERIFY"] = "1000000"
			c := fromEnv(b, e)
			s := NewRedisStore(c)
			defer s.Close()
			counter := new(commandCounter)
			s.client.AddHook(counter)
			s.pingOK.Store(true)
			g := testGateway(b, c, &testProvider{}, s, nil)
			requests := make([]string, b.N)
			bearer := aud == "legacy" || aud == "once"
			for i := range requests {
				if bearer {
					raw, claims, err := c.issue(time.Now(), c.apps["site"], aud, "https://www.example.test", "www.example.test")
					if err != nil {
						b.Fatal(err)
					}
					if claims.SingleUse && s.create(b.Context(), ":pending:"+claims.ID, 1, time.Unix(claims.Expires, 0)) != "" {
						b.Fatal("prepare bearer")
					}
					requests[i] = raw
				} else {
					raw, claims := g.mint("contact", cookieType)
					if n := c.Audiences[aud].uses; n > 0 && s.create(b.Context(), c.rightKey(claims.ID, aud), n, time.Unix(claims.Expires, 0)) != "" {
						b.Fatal("prepare cookie")
					}
					requests[i] = cookieName("contact") + "=" + raw
				}
			}
			samples := make([]int64, b.N)
			counter.count.Store(0)
			b.ReportAllocs()
			b.ResetTimer()
			for i, raw := range requests {
				start := time.Now()
				r := browserRequest("api/v1/verify/"+aud, "")
				if bearer {
					r.Header.Set(c.Server.VerifyHeader, raw)
				} else {
					r.Header.Set("Cookie", raw)
				}
				if w := serve(g, r); w.Code != 204 {
					b.Fatal(w.Code)
				}
				samples[i] = time.Since(start).Nanoseconds()
			}
			b.StopTimer()
			slices.Sort(samples)
			for _, q := range []int{50, 95, 99} {
				b.ReportMetric(float64(samples[(b.N-1)*q/100])/1000, fmt.Sprintf("p%d-us", q))
			}
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
			b.ReportMetric(float64(counter.count.Load())/float64(b.N), "redis/op")
			if stat, err := os.ReadFile("/proc/self/statm"); err == nil {
				var pages, resident int
				fmt.Sscan(string(stat), &pages, &resident)
				b.ReportMetric(float64(resident*os.Getpagesize())/(1<<20), "RSS-MiB")
			}
		})
	}
}
