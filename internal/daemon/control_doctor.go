package daemon

import (
	"github.com/rafe/perch/internal/api"
	"github.com/rafe/perch/internal/auth"
	"github.com/rafe/perch/internal/cloudflare"
	"github.com/rafe/perch/internal/config"
	"github.com/rafe/perch/internal/doctor"
)

// Doctor assembles the environment checks from the control plane's own state
// (compiler options, proxy status, secret scopes) and runs them. Both the CLI
// (POST /v1/doctor) and the dashboard read this, so the check set can't drift.
func (c *Control) Doctor() api.DoctorReport {
	httpsPort := c.opts.HTTPSPort
	if httpsPort == 0 {
		httpsPort = 443
	}
	// Check the canonical cert paths, not whatever the proxy loaded at boot:
	// before first provisioning the proxy has no cert path, but the doctor still
	// needs to point its fix command at where the wildcard should live.
	wildCert, wildKey := c.opts.WildcardCert, c.opts.WildcardKey
	if wildCert == "" {
		wildCert = config.WildcardCertPath()
	}
	if wildKey == "" {
		wildKey = config.WildcardKeyPath()
	}
	cfg := doctor.Config{
		PrivateTLD:       c.opts.PrivateTLD,
		WildcardCert:     wildCert,
		WildcardKey:      wildKey,
		HTTPSPort:        httpsPort,
		CaddyStatus:      c.ProxyStatus(),
		AuthHost:         config.AuthHost,
		PublicDomain:     c.opts.PublicDomain,
		OAuthConfigured:  c.oauthConfigured(),
		OIDCLive:         c.opts.AuthBase != "",
		TunnelConfigured: c.scopeHasKey(cloudflare.Scope, cloudflare.KeyTunnelToken),
	}
	return doctor.Run(cfg)
}

// ProxyStatus reports the embedded Caddy's status ("ok"/"down"/error text).
func (c *Control) ProxyStatus() string {
	if c.proxy == nil {
		return "down"
	}
	return c.proxy.Status()
}

// oauthConfigured reports whether the oauth scope holds all the Google
// credentials. It checks key presence only (via the names-only secrets list);
// values are never read here.
func (c *Control) oauthConfigured() bool {
	refs, err := c.SecretsList()
	if err != nil {
		return false
	}
	have := map[string]bool{}
	for _, r := range refs {
		if r.Scope == auth.OAuthScope {
			have[r.Key] = true
		}
	}
	return have[auth.KeyClientID] && have[auth.KeyClientSecret] && have[auth.KeyCookieSecret]
}

// scopeHasKey reports whether a secret scope contains a key (names-only check).
func (c *Control) scopeHasKey(scope, key string) bool {
	refs, err := c.SecretsList()
	if err != nil {
		return false
	}
	for _, r := range refs {
		if r.Scope == scope && r.Key == key {
			return true
		}
	}
	return false
}
