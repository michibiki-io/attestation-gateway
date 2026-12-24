package attestation

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func strictObject(body []byte, dest any) error {
	d := json.NewDecoder(bytes.NewReader(body))
	open, err := d.Token()
	if err != nil || open != json.Delim('{') {
		return errors.New("expected JSON object")
	}
	keys := map[string]bool{}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		if !ok || keys[name] {
			return errors.New("duplicate or invalid JSON object key")
		}
		keys[name] = true
		var raw json.RawMessage
		if err = d.Decode(&raw); err != nil {
			return err
		}
	}
	close, err := d.Token()
	if err != nil || close != json.Delim('}') {
		return errors.New("invalid JSON object")
	}
	if _, err = d.Token(); err != io.EOF {
		return errors.New("extra JSON data")
	}
	if target, ok := dest.(*map[string]string); ok {
		*target = nil
	}
	return json.Unmarshal(body, dest)
}

type Claims struct {
	Issuer    string `json:"iss"`
	AppID     string `json:"sub"`
	Audience  string `json:"aud"`
	Origin    string `json:"origin"`
	Hostname  string `json:"hostname"`
	Provider  string `json:"provider"`
	Action    string `json:"action"`
	Issued    int64  `json:"iat"`
	Expires   int64  `json:"exp"`
	SingleUse bool   `json:"single_use"`
	ID        string `json:"jti,omitempty"`
}

func (c *Config) issue(now time.Time, a Application, audience, origin, hostname string) (string, Claims, error) {
	ttl := time.Duration(c.Token.TTL)
	single := c.audiences[audience]
	claims := Claims{Issuer: c.Token.Issuer, AppID: a.ID, Audience: audience, Origin: origin,
		Hostname: hostname, Provider: a.Provider, Action: *a.Action, Issued: now.Unix(), SingleUse: single}
	if single {
		ttl = time.Duration(c.Token.SingleUse.TTL)
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			return "", Claims{}, err
		}
		claims.ID = hex.EncodeToString(id[:])
	}
	claims.Expires = now.Add(ttl).Unix()
	signed, err := c.sign("attestation+jwt", claims)
	return signed, claims, err
}

func (c *Config) sign(kind string, claims any) (string, error) {
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	var m jwt.MapClaims
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err = decoder.Decode(&m); err != nil {
		return "", err
	}
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, m)
	token.Header["typ"] = kind
	token.Header["kid"] = c.Token.ActiveKid
	return token.SignedString(c.signingKey)
}

type verification struct {
	claims         Claims
	code           string
	acceptedPolicy bool
}

func (g *Gateway) verifyAndConsume(ctx context.Context, raw, audience string) verification {
	if err := ctx.Err(); err != nil {
		return verification{code: "REQUEST_TIMEOUT"}
	}
	claims, ok := g.cfg.parse(raw)
	if !ok {
		return verification{code: "TOKEN_INVALID"}
	}
	now := g.now().Unix()
	if claims.Issued > now+30 || claims.Expires <= claims.Issued || uint64(claims.Expires)-uint64(claims.Issued) > 3600 {
		return verification{code: "TOKEN_TIME_INVALID"}
	}
	if now >= claims.Expires {
		return verification{code: "TOKEN_EXPIRED"}
	}
	if !g.cfg.bearer(audience) || claims.Audience != audience {
		return verification{code: "AUDIENCE_MISMATCH"}
	}
	if g.cfg.audiences[audience] != claims.SingleUse {
		return verification{code: "MODE_MISMATCH"}
	}
	a, exists := g.cfg.apps[claims.AppID]
	origin, hostname, valid := g.cfg.origin(claims.Origin)
	if !exists || !valid || origin != claims.Origin || hostname != claims.Hostname ||
		a.Provider != claims.Provider || *a.Action != claims.Action ||
		!slices.Contains(a.Origins, origin) || !slices.Contains(a.Audiences, audience) {
		return verification{code: "POLICY_DENIED"}
	}
	result := verification{claims: claims, acceptedPolicy: true}
	result.code = g.right(ctx, claims.ID, audience, "", true)
	return result
}

func (c *Config) parse(raw string) (Claims, bool) {
	var out Claims
	payload, ok := c.payload(raw, "attestation+jwt")
	if !ok {
		return out, false
	}

	var fields map[string]json.RawMessage
	if strictObject(payload, &fields) != nil {
		return out, false
	}
	for _, name := range []string{"iss", "sub", "aud", "origin", "hostname", "provider", "action", "iat", "exp", "single_use"} {
		if field, exists := fields[name]; !exists || string(field) == "null" {
			return out, false
		}
	}
	for name := range fields {
		switch name {
		case "iss", "sub", "aud", "origin", "hostname", "provider", "action", "iat", "exp", "single_use", "jti":
		default:
			return out, false
		}
	}
	if err := json.Unmarshal(payload, &out); err != nil {
		return Claims{}, false
	}
	if out.Issuer != c.Token.Issuer || out.AppID == "" || out.Audience == "" || out.Origin == "" || out.Hostname == "" ||
		out.Provider == "" || out.Action == "" || out.SingleUse && out.ID == "" {
		return Claims{}, false
	}
	return out, true
}

func (c *Config) payload(raw, kind string) ([]byte, bool) {
	if len(raw) > 16384 {
		return nil, false
	}
	parts := strings.SplitN(raw, ".", 4)
	if len(parts) != 3 {
		return nil, false
	}
	var header map[string]json.RawMessage
	h, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil || strictObject(h, &header) != nil {
		return nil, false
	}
	var typ, kid string
	if json.Unmarshal(header["typ"], &typ) != nil || typ != kind ||
		json.Unmarshal(header["kid"], &kid) != nil || !identifier.MatchString(kid) {
		return nil, false
	}
	key, exists := c.verificationKeys[kid]
	if !exists {
		return nil, false
	}
	claims := jwt.MapClaims{}
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithoutClaimsValidation(), jwt.WithJSONNumber(), jwt.WithStrictDecoding())
	token, err := parser.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) { return key, nil })
	if err != nil || !token.Valid {
		return nil, false
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	return payload, err == nil
}
