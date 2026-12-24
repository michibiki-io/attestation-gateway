package attestation

import (
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const turnstileURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
const mockURL = "http://siteverify:8080/turnstile/v0/siteverify"

var identifier = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
var actionPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
var segmentPath = regexp.MustCompile(`^(/[A-Za-z0-9_-]+)+$`)
var headerPattern = regexp.MustCompile(`(?i)^X-[a-z0-9-]+$`)
var durationPattern = regexp.MustCompile(`^[0-9]+[smh]$`)
var firebaseDuration = regexp.MustCompile(`^[0-9]+[smhd]$`)
var hostnamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

type Config struct {
	Generation generation         `yaml:"cookieConfigGeneration"`
	Profiles   map[string]Profile `yaml:"challengeProfiles"`

	Version                 int  `yaml:"version"`
	AllowEmptyRegistrations bool `yaml:"allowEmptyRegistrations"`
	Server                  struct {
		Subpath      string `yaml:"subpath"`
		VerifyHeader string `yaml:"verifyHeader"`
	} `yaml:"server"`
	Token struct {
		Issuer         string            `yaml:"issuer"`
		TTL            duration          `yaml:"ttl"`
		ActiveKid      string            `yaml:"activeKid"`
		PrivateKeyFile string            `yaml:"privateKeyFile"`
		PublicKeys     map[string]string `yaml:"publicKeys"`
		SingleUse      struct {
			Enabled bool     `yaml:"enabled"`
			TTL     duration `yaml:"ttl"`
		} `yaml:"singleUse"`
	} `yaml:"token"`
	Redis         RedisConfig               `yaml:"redis"`
	Providers     map[string]ProviderConfig `yaml:"providers"`
	Applications  []Application             `yaml:"applications"`
	Audiences     map[string]AudienceConfig `yaml:"audiences"`
	Introspection *IntrospectionConfig      `yaml:"introspection"`

	HTTPAddr        string         `yaml:"-"`
	Environment     string         `yaml:"-"`
	LogLevel        string         `yaml:"-"`
	HealthPath      string         `yaml:"-"`
	ReadyPath       string         `yaml:"-"`
	RequestTimeout  time.Duration  `yaml:"-"`
	ProviderTimeout time.Duration  `yaml:"-"`
	ExchangeLimit   int            `yaml:"-"`
	VerifyLimit     int            `yaml:"-"`
	PublicProxies   []netip.Prefix `yaml:"-"`
	AdminProxies    []netip.Prefix `yaml:"-"`
	AdminEnabled    bool           `yaml:"-"`
	AdminMode       string         `yaml:"-"`
	AdminHeader     string         `yaml:"-"`
	AuditDriver     string         `yaml:"-"`
	AuditPath       string         `yaml:"-"`
	AuditDSN        string         `yaml:"-"`
	AuditRetention  int            `yaml:"-"`

	signingKey       ed25519.PrivateKey
	verificationKeys map[string]ed25519.PublicKey
	apps             map[string]Application
	origins          map[string]bool
	mappings         map[string]string // canonical origin + "/" + audience to profile ID
	audiences        map[string]bool   // registered audience to finite-use flag
	standby          bool
	usesRedis        bool
	allSingleUse     bool
}

type duration time.Duration

func (d *duration) UnmarshalYAML(n *yaml.Node) error {
	value, err := parseDuration(n.Value)
	*d = duration(value)
	return err
}

type RedisConfig struct {
	Addr        string `yaml:"addr"`
	Username    string `yaml:"username"`
	PasswordEnv string `yaml:"passwordEnv"`
	DB          int    `yaml:"db"`
	TLS         bool   `yaml:"tlsEnabled"`
	KeyPrefix   string `yaml:"keyPrefix"`
	password    string
}

type ProviderConfig struct {
	Type       string `yaml:"type"`
	VerifyURL  string `yaml:"verifyURL"`
	SecretEnv  string `yaml:"secretEnv"`
	SecretFile string `yaml:"secretFile"`
	secret     string
}

type Application struct {
	SiteKey   string          `yaml:"siteKey"`
	ID        string          `yaml:"id"`
	Origins   []string        `yaml:"origins"`
	Provider  string          `yaml:"provider"`
	Action    *string         `yaml:"action"`
	Audiences []string        `yaml:"audiences"`
	Firebase  *FirebaseConfig `yaml:"firebaseAppCheck"`
}

type FirebaseConfig struct {
	ProjectID          string              `yaml:"projectId"`
	AppID              string              `yaml:"appId"`
	ServiceAccountFile string              `yaml:"serviceAccountFile"`
	TTL                optionalFirebaseTTL `yaml:"ttl"`
}

type optionalFirebaseTTL time.Duration

func (d *optionalFirebaseTTL) UnmarshalYAML(n *yaml.Node) error {
	if !firebaseDuration.MatchString(n.Value) {
		return errors.New("invalid Firebase TTL")
	}
	if strings.HasSuffix(n.Value, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(n.Value, "d"))
		if err != nil || days < 1 || days > 7 {
			return errors.New("Firebase TTL days out of range")
		}
		*d = optionalFirebaseTTL(time.Duration(days) * 24 * time.Hour)
		return nil
	}
	value, err := parseDuration(n.Value)
	if err != nil || value == 0 {
		return errors.New("invalid Firebase TTL")
	}
	*d = optionalFirebaseTTL(value)
	return nil
}

type AudienceConfig struct {
	SingleUse  *bool     `yaml:"singleUse"`
	Transports []string  `yaml:"transports"`
	MaxUses    *useLimit `yaml:"maxUses"`
	uses       int
}

type IntrospectionConfig struct {
	Enabled *bool `yaml:"enabled"`
	TLS     *struct {
		Addr     string `yaml:"addr"`
		CertFile string `yaml:"certFile"`
		KeyFile  string `yaml:"keyFile"`
	} `yaml:"tls"`
	RateLimitIP     *int                  `yaml:"rateLimitIP"`
	RateLimitClient *int                  `yaml:"rateLimitClient"`
	Clients         []IntrospectionClient `yaml:"clients"`
	cert            tls.Certificate
}

type IntrospectionClient struct {
	ID         string `yaml:"id"`
	Enabled    *bool  `yaml:"enabled"`
	SecretFile string `yaml:"secretFile"`
	Audience   string `yaml:"audience"`
	secret     string
}

func Load() (*Config, error) {
	return loadConfig(os.LookupEnv)
}

func loadConfig(lookup func(string) (string, bool)) (*Config, error) {
	c := &Config{
		HTTPAddr: ":8080", Environment: "production", LogLevel: "info",
		HealthPath: "/healthz", ReadyPath: "/readyz",
		RequestTimeout: 20 * time.Second, ProviderTimeout: 10 * time.Second,
		ExchangeLimit: 60, VerifyLimit: 600, AdminMode: "header",
		AdminHeader: "X-Forwarded-User", AuditDriver: "sqlite",
		AuditPath: "/var/lib/attestation-gateway/audit.db", AuditRetention: 30,
		Redis: RedisConfig{Username: "default", KeyPrefix: "attestation"},
	}
	c.Server.Subpath, c.Server.VerifyHeader = "/attestation", "X-Attestation-Token"
	c.Token.TTL, c.Token.SingleUse.TTL = duration(30*time.Minute), duration(2*time.Minute)
	file, hasFile := lookup("ATTESTATION_CONFIG_FILE")
	inline, hasInline := lookup("ATTESTATION_CONFIG_YAML")
	if hasFile && hasInline {
		return nil, errors.New("ATTESTATION_CONFIG_FILE and ATTESTATION_CONFIG_YAML are mutually exclusive")
	}
	if hasFile {
		b, err := readFile(file)
		if err != nil {
			return nil, errors.New("ATTESTATION_CONFIG_FILE is unreadable")
		}
		inline = string(b)
	}
	if hasFile || hasInline {
		if err := decodeConfig(inline, c); err != nil {
			return nil, err
		}
		if c.Version != 1 && c.Version != 2 {
			return nil, errors.New("version must be 1 or 2")
		}
		for _, name := range []string{"ATTESTATION_APP_ID", "ATTESTATION_ORIGINS", "ATTESTATION_AUDIENCES", "ATTESTATION_PROVIDER", "ATTESTATION_ACTION", "TURNSTILE_VERIFY_URL"} {
			if _, exists := lookup(name); exists {
				return nil, fmt.Errorf("%s cannot be combined with YAML", name)
			}
		}
	} else {
		app, _ := lookup("ATTESTATION_APP_ID")
		origins, _ := lookup("ATTESTATION_ORIGINS")
		audiences, _ := lookup("ATTESTATION_AUDIENCES")
		provider := ProviderConfig{Type: "turnstile", SecretEnv: "TURNSTILE_SECRET_KEY"}
		if v, ok := lookup("ATTESTATION_PROVIDER"); ok {
			provider.Type = v
		}
		provider.VerifyURL, _ = lookup("TURNSTILE_VERIFY_URL")
		a := Application{ID: app, Origins: csv(origins), Audiences: csv(audiences), Provider: "default"}
		if v, ok := lookup("ATTESTATION_ACTION"); ok {
			a.Action = &v
		}
		c.Applications = []Application{a}
		c.Providers = map[string]ProviderConfig{"default": provider}
	}

	for k, dst := range map[string]*string{
		"HTTP_ADDR": &c.HTTPAddr, "ATTESTATION_ENV": &c.Environment, "LOG_LEVEL": &c.LogLevel,
		"HEALTH_PATH": &c.HealthPath, "READY_PATH": &c.ReadyPath,
		"ATTESTATION_SUBPATH": &c.Server.Subpath, "VERIFY_HEADER_NAME": &c.Server.VerifyHeader,
		"ATTESTATION_ISSUER": &c.Token.Issuer, "ATTESTATION_ACTIVE_KID": &c.Token.ActiveKid,
		"ATTESTATION_PRIVATE_KEY_FILE": &c.Token.PrivateKeyFile, "ADMIN_AUTH_MODE": &c.AdminMode,
		"ADMIN_USER_HEADER": &c.AdminHeader, "AUDIT_DRIVER": &c.AuditDriver,
		"AUDIT_SQLITE_PATH": &c.AuditPath, "AUDIT_DSN": &c.AuditDSN,
		"REDIS_ADDR": &c.Redis.Addr, "REDIS_USERNAME": &c.Redis.Username, "REDIS_KEY_PREFIX": &c.Redis.KeyPrefix,
	} {
		if v, ok := lookup(k); ok {
			*dst = v
		}
	}
	for k, dst := range map[string]*bool{
		"ATTESTATION_SINGLE_USE_ENABLED": &c.Token.SingleUse.Enabled, "ADMIN_DASHBOARD_ENABLED": &c.AdminEnabled,
		"REDIS_TLS_ENABLED": &c.Redis.TLS,
	} {
		if v, ok := lookup(k); ok {
			if v != "true" && v != "false" {
				return nil, fmt.Errorf("%s must be true or false", k)
			}
			*dst = v == "true"
		}
	}
	for k, dst := range map[string]*int{
		"AUDIT_RETENTION_DAYS": &c.AuditRetention, "RATE_LIMIT_EXCHANGE": &c.ExchangeLimit,
		"RATE_LIMIT_VERIFY": &c.VerifyLimit, "REDIS_DB": &c.Redis.DB,
	} {
		if v, ok := lookup(k); ok {
			n, err := strconv.Atoi(v)
			if err != nil {
				return nil, fmt.Errorf("%s must be an integer", k)
			}
			*dst = n
		}
	}
	for k, dst := range map[string]*time.Duration{
		"REQUEST_TIMEOUT": &c.RequestTimeout, "PROVIDER_TIMEOUT": &c.ProviderTimeout,
		"ATTESTATION_TOKEN_TTL":      (*time.Duration)(&c.Token.TTL),
		"ATTESTATION_SINGLE_USE_TTL": (*time.Duration)(&c.Token.SingleUse.TTL),
	} {
		if v, ok := lookup(k); ok {
			d, err := parseDuration(v)
			if err != nil {
				return nil, fmt.Errorf("%s is invalid", k)
			}
			*dst = d
		}
	}

	var err error
	for name, dst := range map[string]*[]netip.Prefix{"TRUSTED_PROXY_CIDRS": &c.PublicProxies, "ADMIN_PROXY_CIDRS": &c.AdminProxies} {
		raw, _ := lookup(name)
		*dst, err = parseCIDRs(raw)
		if err != nil {
			return nil, fmt.Errorf("%s is invalid", name)
		}
	}
	if err = c.validateServer(); err != nil {
		return nil, err
	}
	if err = c.validatePolicy(lookup); err != nil {
		return nil, err
	}
	if err = c.loadKeys(lookup); err != nil {
		return nil, err
	}
	if err = c.validateIntrospection(); err != nil {
		return nil, err
	}
	return c, nil
}

func parseDuration(s string) (time.Duration, error) {
	if !durationPattern.MatchString(s) {
		return 0, errors.New("expected integer duration with unit s, m or h")
	}
	return time.ParseDuration(s)
}

func csv(s string) []string {
	parts := strings.Split(s, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func decodeConfig(value string, c *Config) error {
	var doc yaml.Node
	d := yaml.NewDecoder(strings.NewReader(value))
	if d.Decode(&doc) != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return errors.New("configuration must be a YAML mapping")
	}
	var extra yaml.Node
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("configuration must be a single YAML document")
	}
	if !validNode(doc.Content[0]) {
		return errors.New("unsupported YAML field, null, alias or duplicate key")
	}
	strict := yaml.NewDecoder(strings.NewReader(value))
	strict.KnownFields(true)
	if strict.Decode(c) != nil {
		return errors.New("configuration contains unknown fields or invalid types")
	}
	return nil
}

func validNode(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode || n.Tag == "!!null" || n.Tag == "!!merge" {
		return false
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || seen[key.Value] {
				return false
			}
			seen[key.Value] = true
		}
	}
	for _, child := range n.Content {
		if !validNode(child) {
			return false
		}
	}
	return true
}

func readFile(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("absolute path required")
	}
	return os.ReadFile(path)
}

func validAddr(addr string) (int, bool) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(port)
	return n, err == nil && n >= 1 && n <= 65535
}

func parseCIDRs(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	if s == "" {
		return out, nil
	}
	for _, x := range csv(s) {
		p, err := netip.ParsePrefix(x)
		if err != nil || p.Addr().Is4In6() {
			return nil, errors.New("invalid CIDR")
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func allowedIP(ip netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

func (c *Config) validateServer() error {
	if _, ok := validAddr(c.HTTPAddr); !ok {
		return errors.New("HTTP_ADDR is invalid")
	}
	if c.Environment != "test" && c.Environment != "production" {
		return errors.New("ATTESTATION_ENV is invalid")
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return errors.New("LOG_LEVEL is invalid")
	}
	c.Server.Subpath = strings.TrimRight(c.Server.Subpath, "/")
	if !segmentPath.MatchString(c.Server.Subpath) {
		return errors.New("ATTESTATION_SUBPATH is invalid")
	}
	for _, p := range []string{c.HealthPath, c.ReadyPath} {
		if !segmentPath.MatchString(p) || p == c.Server.Subpath || strings.HasPrefix(p, c.Server.Subpath+"/") {
			return errors.New("monitor paths are invalid")
		}
	}
	if c.HealthPath == c.ReadyPath {
		return errors.New("monitor paths must differ")
	}
	headers := []string{c.Server.VerifyHeader, c.AdminHeader, "X-Forwarded-For", "X-Attestation-Verified", "X-Attestation-App-ID"}
	seen := map[string]bool{}
	for _, h := range headers {
		k := strings.ToLower(h)
		if !headerPattern.MatchString(h) || seen[k] {
			return errors.New("request header configuration is invalid")
		}
		seen[k] = true
	}
	if c.AdminEnabled && len(c.AdminProxies) == 0 {
		return errors.New("ADMIN_PROXY_CIDRS is required")
	}
	if c.AdminMode != "header" && c.AdminMode != "none" {
		return errors.New("ADMIN_AUTH_MODE is invalid")
	}
	for _, p := range c.PublicProxies {
		for _, a := range c.AdminProxies {
			if p.Overlaps(a) {
				return errors.New("proxy CIDR ranges must be disjoint")
			}
		}
	}
	u, err := url.Parse(c.Token.Issuer)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery {
		return errors.New("ATTESTATION_ISSUER must be an HTTPS URL")
	}
	if c.RequestTimeout < 2*time.Second || c.RequestTimeout > 120*time.Second ||
		c.ProviderTimeout < time.Second || c.ProviderTimeout > 60*time.Second || c.ProviderTimeout >= c.RequestTimeout {
		return errors.New("request or provider timeout out of range")
	}
	for _, ttl := range []duration{c.Token.TTL, c.Token.SingleUse.TTL} {
		if time.Duration(ttl) < time.Minute || time.Duration(ttl) > time.Hour {
			return errors.New("token TTL out of range")
		}
	}
	if !validLimit(c.ExchangeLimit) || !validLimit(c.VerifyLimit) {
		return errors.New("rate limit out of range")
	}
	switch c.AuditDriver {
	case "sqlite":
		if !filepath.IsAbs(c.AuditPath) {
			return errors.New("AUDIT_SQLITE_PATH must be absolute")
		}
	case "postgres", "mariadb":
		if c.AuditDSN == "" {
			return errors.New("AUDIT_DSN required")
		}
	default:
		return errors.New("AUDIT_DRIVER is invalid")
	}
	if c.AuditRetention < 1 || c.AuditRetention > 3650 {
		return errors.New("AUDIT_RETENTION_DAYS out of range")
	}
	return nil
}

func validLimit(n int) bool { return n >= 1 && n <= 1000000 }

func (c *Config) validatePolicy(lookup func(string) (string, bool)) error {
	c.standby = len(c.Profiles) == 0 && c.AllowEmptyRegistrations && len(c.Applications) == 0 && len(c.Audiences) == 0 &&
		(c.Introspection == nil || len(c.Introspection.Clients) == 0)
	if !c.standby && (len(c.Providers) == 0 || len(c.Applications) == 0) {
		return errors.New("providers and applications are required")
	}
	for id, p := range c.Providers {
		if !identifier.MatchString(id) || p.Type != "turnstile" {
			return errors.New("invalid provider ID or type")
		}
		if p.VerifyURL == "" {
			p.VerifyURL = turnstileURL
		}
		if p.VerifyURL != turnstileURL && (c.Environment != "test" || p.VerifyURL != mockURL) {
			return errors.New("provider verifyURL is not permitted")
		}
		if (p.SecretEnv == "") == (p.SecretFile == "") {
			return errors.New("provider must specify exactly one secret reference")
		}
		if c.standby {
			if p.SecretFile != "" && !filepath.IsAbs(p.SecretFile) {
				return errors.New("provider secret file path must be absolute")
			}
			continue
		}
		if p.SecretEnv != "" {
			p.secret, _ = lookup(p.SecretEnv)
		} else {
			b, err := readFile(p.SecretFile)
			if err != nil {
				return errors.New("provider secret file is unreadable")
			}
			p.secret = strings.TrimSpace(string(b))
		}
		if strings.TrimSpace(p.secret) == "" {
			return errors.New("provider secret is required")
		}
		c.Providers[id] = p
	}
	if c.standby {
		return c.resolveProfiles()
	}
	c.apps = make(map[string]Application)
	c.origins = make(map[string]bool)
	c.audiences = make(map[string]bool)
	for _, a := range c.Applications {
		if !identifier.MatchString(a.ID) || c.apps[a.ID].ID != "" || len(a.Origins) == 0 || len(a.Audiences) == 0 || c.Providers[a.Provider].Type == "" {
			return errors.New("invalid or duplicate application or provider reference")
		}
		if a.Action == nil {
			v := "attestation"
			a.Action = &v
		}
		if !actionPattern.MatchString(*a.Action) {
			return errors.New("application action is invalid")
		}
		seenOrigins := map[string]bool{}
		for i, raw := range a.Origins {
			o, _, ok := c.origin(raw)
			if !ok || seenOrigins[o] || c.Version != 2 && c.origins[o] {
				return errors.New("invalid or duplicate origin")
			}
			seenOrigins[o] = true
			a.Origins[i] = o
			c.origins[o] = true
		}
		seen := map[string]bool{}
		for _, id := range a.Audiences {
			if !identifier.MatchString(id) || seen[id] {
				return errors.New("invalid or duplicate audience")
			}
			seen[id] = true
			c.audiences[id] = c.Token.SingleUse.Enabled
		}
		if f := a.Firebase; f != nil {
			if f.ProjectID == "" || f.AppID == "" || strings.ContainsAny(f.ProjectID+f.AppID, "/?#%\\") ||
				!filepath.IsAbs(f.ServiceAccountFile) {
				return errors.New("invalid Firebase App Check configuration")
			}
			if f.TTL == 0 {
				f.TTL = optionalFirebaseTTL(30 * time.Minute)
			}
			if time.Duration(f.TTL) < 30*time.Minute || time.Duration(f.TTL) > 7*24*time.Hour {
				return errors.New("Firebase TTL out of range")
			}
		}
		c.apps[a.ID] = a
	}
	for id, a := range c.Audiences {
		if _, ok := c.audiences[id]; !ok {
			return errors.New("audience override references an unassigned audience")
		}
		if a.SingleUse != nil {
			c.audiences[id] = *a.SingleUse
		}
	}
	if err := c.resolveProfiles(); err != nil {
		return err
	}
	c.allSingleUse = true
	for _, single := range c.audiences {
		c.usesRedis = c.usesRedis || single
		c.allSingleUse = c.allSingleUse && single
	}
	if !c.usesRedis {
		return nil
	}
	if host, _, err := net.SplitHostPort(c.Redis.Addr); err != nil || host == "" {
		return errors.New("REDIS_ADDR is required")
	}
	if _, ok := validAddr(c.Redis.Addr); !ok || c.Redis.DB < 0 || !identifier.MatchString(c.Redis.KeyPrefix) || c.Redis.Username == "" {
		return errors.New("Redis configuration is invalid")
	}
	if c.Redis.PasswordEnv != "" {
		c.Redis.password, _ = lookup(c.Redis.PasswordEnv)
		if c.Redis.password == "" {
			return errors.New("referenced Redis password is required")
		}
	} else {
		c.Redis.password, _ = lookup("REDIS_PASSWORD")
	}
	return nil
}

func (c *Config) origin(raw string) (string, string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" ||
		u.ForceQuery || u.Host == "" || strings.ContainsAny(raw, ",#") {
		return "", "", false
	}
	host := strings.ToLower(u.Hostname())
	address, addrErr := netip.ParseAddr(host)
	if addrErr != nil && !hostnamePattern.MatchString(host) {
		return "", "", false
	}
	if addrErr == nil && address.Zone() != "" {
		return "", "", false
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", "", false
	}
	switch u.Scheme {
	case "https":
	case "http":
		if c.Environment != "test" || (host != "localhost" && host != "127.0.0.1" && host != "::1") {
			return "", "", false
		}
	default:
		return "", "", false
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", "", false
		}
		port = strconv.Itoa(n)
	}
	if u.Scheme == "https" && port == "443" || u.Scheme == "http" && port == "80" {
		port = ""
	}
	authority := host
	if port != "" {
		authority = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	return u.Scheme + "://" + authority, host, true
}

func (c *Config) loadKeys(lookup func(string) (string, bool)) error {
	if !identifier.MatchString(c.Token.ActiveKid) {
		return errors.New("ATTESTATION_ACTIVE_KID is invalid")
	}
	raw, envSet := lookup("ATTESTATION_PRIVATE_KEY_B64")
	if envSet == (c.Token.PrivateKeyFile != "") {
		return errors.New("exactly one signing key source is required")
	}
	var b []byte
	var err error
	if envSet {
		b, err = base64.StdEncoding.Strict().DecodeString(raw)
	} else {
		b, err = readFile(c.Token.PrivateKeyFile)
	}
	if err != nil {
		return errors.New("invalid signing key source")
	}
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" || len(strings.TrimSpace(string(rest))) != 0 {
		return errors.New("signing key must be PKCS#8 PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return errors.New("signing key must be Ed25519")
	}
	c.signingKey = key
	if raw, ok = lookup("ATTESTATION_PUBLIC_KEYS_JSON"); ok {
		if err := strictObject([]byte(raw), &c.Token.PublicKeys); err != nil {
			return errors.New("ATTESTATION_PUBLIC_KEYS_JSON is invalid")
		}
	}
	c.verificationKeys = map[string]ed25519.PublicKey{c.Token.ActiveKid: key.Public().(ed25519.PublicKey)}
	for kid, value := range c.Token.PublicKeys {
		b, err := base64.StdEncoding.Strict().DecodeString(value)
		block, rest := pem.Decode(b)
		if err != nil || !identifier.MatchString(kid) || block == nil || block.Type != "PUBLIC KEY" || len(strings.TrimSpace(string(rest))) != 0 {
			return errors.New("invalid verification key")
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		pub, ok := parsed.(ed25519.PublicKey)
		if err != nil || !ok {
			return errors.New("verification key must be Ed25519")
		}
		if old, ok := c.verificationKeys[kid]; ok && subtle.ConstantTimeCompare(old, pub) != 1 {
			return errors.New("conflicting verification key ID")
		}
		c.verificationKeys[kid] = pub
	}
	return nil
}

func (c *Config) validateIntrospection() error {
	i := c.Introspection
	if i == nil {
		return nil
	}
	if i.Enabled == nil {
		return errors.New("introspection.enabled is required")
	}
	if !*i.Enabled {
		if i.TLS != nil || i.RateLimitIP != nil || i.RateLimitClient != nil || i.Clients != nil {
			return errors.New("disabled introspection has additional configuration")
		}
		c.Introspection = nil
		return nil
	}
	if i.TLS == nil {
		return errors.New("introspection TLS is required")
	}
	if !c.standby && len(i.Clients) == 0 {
		return errors.New("introspection clients are required")
	}
	port, ok := validAddr(i.TLS.Addr)
	mainPort, _ := validAddr(c.HTTPAddr)
	if !ok || port == mainPort {
		return errors.New("invalid introspection TLS address")
	}
	certPEM, certErr := readFile(i.TLS.CertFile)
	keyPEM, keyErr := readFile(i.TLS.KeyFile)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if certErr != nil || keyErr != nil || err != nil || cert.Leaf == nil {
		return errors.New("invalid introspection TLS key pair")
	}
	if cert.Leaf.NotBefore.After(time.Now()) || !cert.Leaf.NotAfter.After(time.Now()) {
		return errors.New("introspection TLS certificate is outside its validity period")
	}
	if pub, ok := cert.Leaf.PublicKey.(ed25519.PublicKey); ok && pub.Equal(c.signingKey.Public()) {
		return errors.New("introspection TLS and JWT keys must differ")
	}
	i.cert = cert
	if i.RateLimitIP == nil {
		v := 600
		i.RateLimitIP = &v
	}
	if i.RateLimitClient == nil {
		v := 600
		i.RateLimitClient = &v
	}
	if !validLimit(*i.RateLimitIP) || !validLimit(*i.RateLimitClient) {
		return errors.New("introspection rate limit is invalid")
	}
	if c.standby {
		return nil
	}
	ids, files, secrets := map[string]bool{}, map[string]bool{}, map[string]bool{}
	enabled := false
	for n := range i.Clients {
		client := &i.Clients[n]
		_, audOK := c.audiences[client.Audience]
		path := filepath.Clean(client.SecretFile)
		if !identifier.MatchString(client.ID) || ids[client.ID] || !audOK || !c.bearer(client.Audience) || client.Enabled == nil || files[path] {
			return errors.New("invalid or duplicate introspection client")
		}
		b, err := readFile(client.SecretFile)
		value := strings.TrimSuffix(string(b), "\n")
		raw, decodeErr := base64.RawURLEncoding.Strict().DecodeString(value)
		if err != nil || decodeErr != nil || len(raw) != 32 || len(value) != 43 || secrets[value] {
			return errors.New("invalid or shared introspection client secret")
		}
		client.secret = value
		ids[client.ID], files[path], secrets[value] = true, true, true
		enabled = enabled || *client.Enabled
	}
	if !enabled {
		return errors.New("introspection requires at least one enabled client")
	}
	return nil
}
