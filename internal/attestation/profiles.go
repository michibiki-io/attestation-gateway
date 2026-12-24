package attestation

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type generation int64

func (g *generation) UnmarshalYAML(n *yaml.Node) error {
	var value int64
	if n.Tag != "!!int" || n.Decode(&value) != nil || value < 1 {
		return errors.New("generation must be a positive integer")
	}
	*g = generation(value)
	return nil
}

type useLimit int

func (l *useLimit) UnmarshalYAML(n *yaml.Node) error {
	if n.Tag == "!!str" && n.Value == "unlimited" {
		*l = 0
		return nil
	}
	var value int
	if n.Tag != "!!int" || n.Decode(&value) != nil || value < 1 || value > 1000 {
		return errors.New("invalid maxUses")
	}
	*l = useLimit(value)
	return nil
}

type Profile struct {
	AppID     string    `yaml:"appId"`
	Origin    string    `yaml:"origin"`
	Return    string    `yaml:"returnPath"`
	TTL       *duration `yaml:"tokenTTL"`
	Audiences []string  `yaml:"audiences"`
	Required  []string  `yaml:"requiredAvailableAudiences"`
	caps      []int
}

func (c *Config) bearer(id string) bool {
	return c.Version != 2 || slices.Contains(c.Audiences[id].Transports, "bearer")
}

var returnPath = regexp.MustCompile(`^/([A-Za-z0-9_~-][A-Za-z0-9._~-]*/)*([A-Za-z0-9_~-][A-Za-z0-9._~-]*)?$`)
var siteKeyPattern = regexp.MustCompile("^[a-zA-Z0-9_-]{1,256}$")

func validBrowserHost(host string) bool {
	if len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

func (c *Config) resolveProfiles() error {
	if c.Version != 2 {
		if c.Profiles != nil || c.Generation != 0 {
			return errors.New("profiles require v2")
		}
		for _, a := range c.Audiences {
			if a.MaxUses != nil || a.Transports != nil {
				return errors.New("transport policy requires v2")
			}
		}
		for _, a := range c.Applications {
			if a.SiteKey != "" {
				return errors.New("siteKey requires v2")
			}
		}
		return nil
	}
	if c.Audiences == nil {
		c.Audiences = map[string]AudienceConfig{}
	}
	for id := range c.audiences {
		a := c.Audiences[id]
		if a.Transports == nil {
			a.Transports = []string{"cookie"}
		}
		if len(a.Transports) == 0 {
			return errors.New("empty transports")
		}
		for i, t := range a.Transports {
			if t != "cookie" && t != "bearer" || slices.Contains(a.Transports[:i], t) {
				return errors.New("invalid transport")
			}
		}
		a.uses = 1
		if a.SingleUse != nil && !*a.SingleUse {
			a.uses = 0
		}
		if a.MaxUses != nil {
			if a.SingleUse != nil && int(*a.MaxUses) != a.uses {
				return errors.New("singleUse conflicts with maxUses")
			}
			a.uses = int(*a.MaxUses)
		}
		if a.uses > 1 && slices.Contains(a.Transports, "bearer") {
			return errors.New("multiple uses require cookie only")
		}
		c.Audiences[id] = a
		c.audiences[id] = a.uses != 0
	}
	c.mappings = map[string]string{}
	if len(c.Profiles) > 0 {
		if c.Generation < 1 || len(c.PublicProxies) == 0 || strings.HasPrefix(strings.ToLower(c.Server.VerifyHeader), "x-forwarded-") {
			return errors.New("profiles require positive generation, trusted proxies and distinct verification header")
		}
		c.usesRedis = true
	}
	for id, p := range c.Profiles {
		app := c.apps[p.AppID]
		origin, host, ok := c.origin(p.Origin)
		if !identifier.MatchString(id) || id == "assets" || !siteKeyPattern.MatchString(app.SiteKey) ||
			!ok || !validBrowserHost(host) || !strings.HasPrefix(origin, "https://") || !slices.Contains(app.Origins, origin) || len(p.Audiences) == 0 ||
			!returnPath.MatchString(p.Return) || strings.HasPrefix(p.Return, c.Server.Subpath+"/") {
			return errors.New("invalid challenge profile")
		}
		p.Origin = origin
		if p.TTL == nil {
			ttl := duration(time.Hour)
			p.TTL = &ttl
		}
		if time.Duration(*p.TTL) < time.Minute || time.Duration(*p.TTL) > time.Hour {
			return errors.New("invalid profile TTL")
		}
		for _, aud := range p.Audiences {
			key := origin + "/" + aud
			if !slices.Contains(app.Audiences, aud) || !slices.Contains(c.Audiences[aud].Transports, "cookie") || c.mappings[key] != "" {
				return errors.New("invalid or ambiguous profile audience")
			}
			c.mappings[key] = id
			p.caps = append(p.caps, c.Audiences[aud].uses)
		}
		for i, aud := range p.Required {
			if !slices.Contains(p.Audiences, aud) || c.Audiences[aud].uses == 0 || slices.Contains(p.Required[:i], aud) {
				return errors.New("required audience must be finite and unique")
			}
		}
		c.Profiles[id] = p
	}
	for _, app := range c.apps {
		for _, aud := range app.Audiences {
			if !c.bearer(aud) && !slices.ContainsFunc(app.Origins, func(o string) bool { return c.Profiles[c.mappings[o+"/"+aud]].AppID == app.ID }) {
				return errors.New("cookie audience has no profile")
			}
		}
	}
	return nil
}
