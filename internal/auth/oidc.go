// Package auth builds and supervises the OIDC edge: oauth2-proxy runs as a
// managed subprocess doing Google authN + the SSO cookie, while perch's own
// authz module does authZ (see internal/proxy/authz). We never implement OAuth
// ourselves — we configure a vetted proxy and verify its result.
//
// oauth2-proxy is configured as a pure forward-auth endpoint: its /oauth2/auth
// returns 202 (with X-Auth-Request-* headers) for an authenticated session and
// 401 otherwise; /oauth2/start begins the login redirect; /oauth2/callback
// completes it. The authz module calls /oauth2/auth per request.
package auth

import "strings"

// OAuthScope is the secret scope holding the Google client credentials and the
// cookie secret. Operators populate it via `perch secrets set … --scope oauth`.
const OAuthScope = "oauth"

// Secret keys within the oauth scope.
const (
	KeyClientID     = "CLIENT_ID"
	KeyClientSecret = "CLIENT_SECRET"
	KeyCookieSecret = "COOKIE_SECRET" // 32 bytes, base64; oauth2-proxy requirement
)

// DefaultListen is the loopback address oauth2-proxy binds; it is the AuthBase
// the authz module forward-auths to.
const DefaultListen = "127.0.0.1:4180"

// Settings are the resolved inputs for an oauth2-proxy invocation.
type Settings struct {
	ClientID     string
	ClientSecret string
	CookieSecret string
	Listen       string // http address, default DefaultListen
	CookieDomain string // e.g. .perch.dev
	RedirectURL  string // e.g. https://auth.perch.dev/oauth2/callback
	EmailDomains []string
}

// SettingsFromEnv reads the oauth scope's resolved KEY=VALUE map. ok is false if
// any required credential is missing, in which case the OIDC edge stays off.
func SettingsFromEnv(env map[string]string, cookieDomain, redirectURL string) (Settings, bool) {
	s := Settings{
		ClientID:     env[KeyClientID],
		ClientSecret: env[KeyClientSecret],
		CookieSecret: env[KeyCookieSecret],
		Listen:       DefaultListen,
		CookieDomain: cookieDomain,
		RedirectURL:  redirectURL,
		EmailDomains: []string{"*"}, // authZ is ours; let any verified Google email in
	}
	if s.ClientID == "" || s.ClientSecret == "" || s.CookieSecret == "" {
		return Settings{}, false
	}
	return s, true
}

// AuthBase returns the base URL the authz module forward-auths to.
func (s Settings) AuthBase() string { return "http://" + s.Listen }

// Args builds the oauth2-proxy argument vector for forward-auth mode. The
// upstream is static://202 so /oauth2/auth answers 202 when authenticated;
// --set-xauthrequest exposes the verified identity headers; --reverse-proxy
// trusts the X-Forwarded-* the authz module sends.
func (s Settings) Args() []string {
	listen := s.Listen
	if listen == "" {
		listen = DefaultListen
	}
	args := []string{
		"--provider=google",
		"--client-id=" + s.ClientID,
		"--client-secret=" + s.ClientSecret,
		"--cookie-secret=" + s.CookieSecret,
		"--http-address=" + listen,
		"--upstream=static://202",
		"--reverse-proxy=true",
		"--set-xauthrequest=true",
		"--skip-provider-button=true",
		"--email-domain=" + strings.Join(s.EmailDomains, ","),
	}
	if s.CookieDomain != "" {
		args = append(args,
			"--cookie-domain="+s.CookieDomain,
			"--whitelist-domain="+strings.TrimPrefix(s.CookieDomain, "."),
			"--whitelist-domain="+s.CookieDomain,
		)
	}
	if s.RedirectURL != "" {
		args = append(args, "--redirect-url="+s.RedirectURL)
	}
	return args
}
