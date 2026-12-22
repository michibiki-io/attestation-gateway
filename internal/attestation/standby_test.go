package attestation

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStandbyConfigurationAndRoutes(t *testing.T) {
	env := testEnv(t)
	for _, key := range []string{
		"ATTESTATION_APP_ID", "ATTESTATION_ORIGINS", "ATTESTATION_AUDIENCES", "ATTESTATION_ACTION",
		"TURNSTILE_SECRET_KEY",
	} {
		delete(env, key)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"attestation-gateway"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{
		certPath: {Type: "CERTIFICATE", Bytes: certDER},
		keyPath:  {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(name, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const optIn = "allowEmptyRegistrations: true\n"
	const provider = "providers: {default: {type: turnstile, secretEnv: TURNSTILE_SECRET_KEY}}\n"
	const registration = `applications:
  - {id: site, origins: ["https://www.example.test"], provider: default, audiences: [api-a]}
audiences: {api-a: {singleUse: true}}
`
	tlsConfig := fmt.Sprintf("introspection:\n  enabled: true\n  tls: {addr: ':8443', certFile: %q, keyFile: %q}\n", certPath, keyPath)
	clientsEmpty := "  clients: []\n"
	base := "version: 1\n"
	for _, tc := range []struct{ name, policy string }{
		{"omitted", base + optIn},
		{"explicit", base + optIn + provider + "applications: []\naudiences: {}\nredis: {passwordEnv: MISSING}\n" + tlsConfig + clientsEmpty},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env["ATTESTATION_CONFIG_YAML"] = tc.policy
			cfg := fromEnv(t, env)
			providers, firebase, err := cfg.adapters()
			if err != nil || len(providers) != 0 || len(firebase) != 0 || NewRedisStore(cfg) != nil {
				t.Fatal("standby initialized consumer dependencies")
			}
			g, err := New(cfg, providers, firebase, nil, nil, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			for _, probe := range []struct{ path, body string }{
				{"/healthz", `{"status":"ok"}`},
				{"/readyz", `{"mode":"standby","status":"ready"}`},
			} {
				w := httptest.NewRecorder()
				g.ServeHTTP(w, httptest.NewRequest(http.MethodGet, probe.path, nil))
				if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != probe.body {
					t.Fatalf("%s: HTTP %d %s", probe.path, w.Code, w.Body)
				}
			}
			if w := exchangeRequest(g, "unused", "api-a"); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), `"token"`) {
				t.Fatalf("standby exchange: HTTP %d %s", w.Code, w.Body)
			}
			if w := forwardRequest(g, "unused", "api-a"); w.Code != http.StatusNotFound || w.Header().Get("X-Attestation-Verified") != "" {
				t.Fatalf("standby ForwardAuth: HTTP %d %s", w.Code, w.Body)
			}
			if tc.name == "explicit" {
				w := introspectRequest(g, "unused", "backend-a", strings.Repeat("a", 43))
				if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
					t.Fatalf("standby introspection: HTTP %d %s", w.Code, w.Body)
				}
			}
		})
	}

	turnstile := map[string]string{"TURNSTILE_SECRET_KEY": "fixture"}
	withRedis := map[string]string{"TURNSTILE_SECRET_KEY": "fixture", "REDIS_ADDR": "redis:6379"}
	for _, tc := range []struct {
		name, policy, want string
		extraEnv           map[string]string
	}{
		{"missing opt-in", base + tlsConfig + clientsEmpty, "providers and applications", nil},
		{"bad application", base + optIn + provider + "applications: [{}]\n", "invalid or duplicate application", turnstile},
		{"orphan audience", base + optIn + "audiences: {api-a: {}}\n", "providers and applications", nil},
		{"orphan client", base + optIn + tlsConfig + "  clients: [{}]\n", "providers and applications", nil},
		{"null collection", base + optIn + "applications: null\n", "unsupported YAML", nil},
		{"bad provider", base + optIn + "providers: {default: {type: turnstile}}\n", "exactly one secret reference", nil},
		{"missing TLS", base + optIn + "introspection: {enabled: true}\n", "TLS is required", nil},
		{"bad TLS", base + optIn + strings.Replace(tlsConfig, keyPath, certPath, 1), "invalid introspection TLS key pair", nil},
		{"missing Turnstile secret", base + optIn + provider + registration, "provider secret is required", nil},
		{"missing Redis", base + optIn + provider + registration, "REDIS_ADDR is required", turnstile},
		{"missing clients", base + optIn + provider + registration + tlsConfig + clientsEmpty, "clients are required", withRedis},
		{"invalid client credentials", base + optIn + provider + registration + tlsConfig +
			fmt.Sprintf("  clients: [{id: backend-a, audience: api-a, enabled: true, secretFile: %q}]\n", certPath), "invalid or shared introspection client secret", withRedis},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := maps.Clone(env)
			env["ATTESTATION_CONFIG_YAML"] = tc.policy
			maps.Copy(env, tc.extraEnv)
			_, err := loadConfig(func(key string) (string, bool) { value, ok := env[key]; return value, ok })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("wanted %q, got %v", tc.want, err)
			}
		})
	}
}
