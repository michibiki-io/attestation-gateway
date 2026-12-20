package attestation

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func publicKey(t *testing.T, c *Config) string {
	t.Helper()
	encoded, err := x509.MarshalPKIXPublicKey(c.signingKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encoded}))
}

func withPublicKeys(t *testing.T, env map[string]string, keys map[string]string) map[string]string {
	t.Helper()
	res := maps.Clone(env)
	payload, err := json.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	res["ATTESTATION_PUBLIC_KEYS_JSON"] = string(payload)
	return res
}

func TestKeyRotationAcrossBothVerificationPaths(t *testing.T) {
	envA := testEnv(t)
	envB := testEnv(t)
	envB["ATTESTATION_ACTIVE_KID"] = "key-b"
	cfgA, cfgB := fromEnv(t, envA), fromEnv(t, envB)
	keyA, keyB := publicKey(t, cfgA), publicKey(t, cfgB)
	now := time.Now()
	gw := func(cfg *Config) *Gateway {
		configureTestIntrospection(cfg)
		g := testGateway(t, cfg, &testProvider{}, nil, nil)
		g.now = func() time.Time { return now }
		return g
	}
	orig := gw(cfgA)
	jwtA := parseIssued(t, exchangeRequest(orig, "before-rotation", "api-a"))
	prepared := gw(fromEnv(t, withPublicKeys(t, envA, map[string]string{"key-b": keyB})))
	rotated := gw(fromEnv(t, withPublicKeys(t, envB, map[string]string{"key-a": keyA, "key-b": keyB})))
	jwtB := parseIssued(t, exchangeRequest(rotated, "after-rotation", "api-a"))
	for _, check := range []struct {
		g         *Gateway
		jwt       string
		available bool
	}{
		{prepared, jwtA, true}, {prepared, jwtB, true}, {rotated, jwtA, true}, {rotated, jwtB, true},
		{gw(cfgB), jwtA, false}, {gw(cfgB), jwtB, true},
	} {
		forward := forwardRequest(check.g, check.jwt, "api-a")
		introspect := introspectRequest(check.g, check.jwt, "backend-a", strings.Repeat("a", 43))
		if check.available {
			if forward.Code != 204 || introspect.Code != 200 || !strings.Contains(introspect.Body.String(), `"active":true`) {
				t.Fatalf("verification during rotation failed: %d, %d", forward.Code, introspect.Code)
			}
		} else if forward.Code != 401 || !strings.Contains(forward.Body.String(), `"TOKEN_INVALID"`) ||
			introspect.Code != 200 || strings.TrimSpace(introspect.Body.String()) != `{"active":false}` {
			t.Fatal("retired issuer key was not rejected")
		}
	}
	for _, keys := range []map[string]string{{"key-b": keyA}, {"key-a": base64.StdEncoding.EncodeToString([]byte("invalid PEM"))}} {
		env := withPublicKeys(t, envB, keys)
		c, err := loadConfig(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
		if err == nil || c != nil {
			t.Fatal("invalid verification key accepted")
		}
	}
}

func TestVerificationTimeAndRequiredClaims(t *testing.T) {
	cfg := fromEnv(t, testEnv(t))
	g := testGateway(t, cfg, &testProvider{}, nil, nil)
	g.now = func() time.Time { return time.Unix(1800000000, 0) }
	now := g.now().Unix()
	for _, tc := range []struct {
		name     string
		iat, exp int64
		single   bool
		want     string
	}{
		{"valid with clock tolerance", now + 30, now + 90, false, ""},
		{"future clock beyond tolerance", now + 31, now + 90, false, "TOKEN_TIME_INVALID"},
		{"maximum lifetime exceeded", now - 60, now + 3541, false, "TOKEN_TIME_INVALID"},
		{"expiry boundary", now - 60, now, false, "TOKEN_EXPIRED"},
		{"single-use ID required", now, now + 60, true, "TOKEN_INVALID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := jwt.MapClaims{"iss": cfg.Token.Issuer, "sub": "site", "aud": "api-a", "origin": "https://www.example.test",
				"hostname": "www.example.test", "provider": "default", "action": "submit", "iat": tc.iat, "exp": tc.exp, "single_use": tc.single}
			j := jwt.NewWithClaims(jwt.SigningMethodEdDSA, fields)
			j.Header["typ"], j.Header["kid"] = "attestation+jwt", cfg.Token.ActiveKid
			signed, err := j.SignedString(cfg.signingKey)
			if err != nil {
				t.Fatal(err)
			}
			result := g.verifyAndConsume(t.Context(), signed, "api-a")
			if result.code != tc.want {
				t.Fatalf("got %q want %q", result.code, tc.want)
			}
		})
	}
}
