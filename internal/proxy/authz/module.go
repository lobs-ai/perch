// Package authz is the perch Caddy handler module (http.handlers.perch_authz).
// The compiler places one in front of every authenticated route. It performs
// the request-time I/O the pure decision core can't: strip inbound identity
// headers, detect a loopback source, validate a bearer token, and (when needed)
// forward-auth to oauth2-proxy — then it applies internal/authz.Decide and
// either injects the verified X-Perch-* identity, redirects to login, or 403s.
package authz

import (
	"crypto/subtle"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"github.com/rafe/perch/internal/authz"
	"github.com/rafe/perch/internal/tailnet"
	"github.com/rafe/perch/internal/token"
)

func init() { caddy.RegisterModule(Handler{}) }

// Handler is the per-route authz middleware. Its fields are populated from the
// compiled Caddy JSON; token hashes and the allowlist are re-emitted on every
// registry change so revocation/allow edits take effect on reload.
type Handler struct {
	Owner       string   `json:"owner,omitempty"`
	Access      string   `json:"access,omitempty"`
	Allow       []string `json:"allow,omitempty"`
	OpenPaths   []string `json:"open_paths,omitempty"`
	Reach       string   `json:"reach,omitempty"`
	AuthBase    string   `json:"auth_base,omitempty"`    // oauth2-proxy base URL ("" = OIDC off)
	Reauth      string   `json:"reauth,omitempty"`       // step-up freshness window, e.g. "5m"
	TokenHashes []string `json:"token_hashes,omitempty"` // sha256 hex of live tokens

	logger *zap.Logger
	client *http.Client
}

// CaddyModule registers the module under the http handlers namespace.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.perch_authz",
		New: func() caddy.Module { return new(Handler) },
	}
}

// Provision wires the logger and the forward-auth HTTP client.
func (h *Handler) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger()
	h.client = &http.Client{
		Timeout: 5 * time.Second,
		// Never follow oauth2-proxy's redirects; a 401 is a signal, not a hop.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return nil
}

// ServeHTTP enforces the route's access policy.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	// Invariant #2: never trust client-supplied identity. Strip before anything.
	stripPerchHeaders(r.Header)

	req := authz.Request{
		Access:         h.Access,
		Owner:          h.Owner,
		Allow:          h.Allow,
		OpenPaths:      h.OpenPaths,
		Reach:          h.Reach,
		Path:           r.URL.Path,
		FromLoopback:   isLoopback(r.RemoteAddr),
		OIDCConfigured: h.AuthBase != "",
	}
	if tok := bearerToken(r); tok != "" {
		req.BearerValid = h.tokenValid(tok)
	}
	// Establish identity. Tailnet reach resolves the Tailscale user via whois
	// (no OIDC); other reaches forward-auth to oauth2-proxy. Either is skipped
	// when a valid token already settles the request.
	switch {
	case req.BearerValid:
		// already settled
	case h.Reach == "tailnet":
		if id, err := tailnet.Whois(r.RemoteAddr); err == nil {
			req.Authenticated = true
			req.VerifiedEmail = id.LoginName
			req.VerifiedName = id.DisplayName
			req.VerifiedVia = authz.ViaTailnet
		}
	case h.AuthBase != "" && !settledWithoutOIDC(req):
		if email, user, name, ok := h.forwardAuth(r); ok {
			req.Authenticated = true
			req.VerifiedEmail = email
			req.VerifiedUser = user
			req.VerifiedName = name
		}
	}

	dec, id := authz.Decide(req)
	switch dec {
	case authz.Allow:
		injectPerchHeaders(r.Header, id)
		return next.ServeHTTP(w, r)
	case authz.Challenge:
		target := strings.TrimRight(h.AuthBase, "/") + "/oauth2/start?rd=" + url.QueryEscape(currentURL(r))
		if h.Reauth != "" {
			// Sensitive app: force the IdP to re-prompt for credentials. (Windowed
			// step-up — re-prompt only when the session is older than Reauth —
			// needs auth_time from oauth2-proxy; tracked as a spike.)
			target += "&prompt=login"
		}
		http.Redirect(w, r, target, http.StatusFound)
		return nil
	default:
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "403 — not authorized for this app\n")
		return nil
	}
}

// settledWithoutOIDC reports whether the outcome is already determined without
// consulting oauth2-proxy (a valid token, or private+me loopback owner-trust).
func settledWithoutOIDC(r authz.Request) bool {
	if r.BearerValid {
		return true
	}
	return r.Reach == "private" && r.Access == "me" && r.FromLoopback
}

// forwardAuth asks oauth2-proxy whether the request carries a valid session,
// returning the verified identity on success. A non-2xx (typically 401) means
// unauthenticated.
func (h *Handler) forwardAuth(r *http.Request) (email, user, name string, ok bool) {
	areq, err := http.NewRequest(http.MethodGet, strings.TrimRight(h.AuthBase, "/")+"/oauth2/auth", nil)
	if err != nil {
		return "", "", "", false
	}
	if c := r.Header.Get("Cookie"); c != "" {
		areq.Header.Set("Cookie", c)
	}
	areq.Header.Set("X-Forwarded-Host", r.Host)
	areq.Header.Set("X-Forwarded-Uri", r.URL.RequestURI())
	areq.Header.Set("X-Forwarded-Proto", "https")

	resp, err := h.client.Do(areq)
	if err != nil {
		if h.logger != nil {
			h.logger.Warn("forward-auth request failed", zap.Error(err))
		}
		return "", "", "", false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return "", "", "", false
	}
	return resp.Header.Get("X-Auth-Request-Email"),
		resp.Header.Get("X-Auth-Request-User"),
		resp.Header.Get("X-Auth-Request-Preferred-Username"),
		true
}

// tokenValid hashes the presented bearer and compares (in constant time)
// against the route's live token hashes.
func (h *Handler) tokenValid(presented string) bool {
	want := token.Hash(presented)
	for _, hsh := range h.TokenHashes {
		if subtle.ConstantTimeCompare([]byte(want), []byte(hsh)) == 1 {
			return true
		}
	}
	return false
}

// --- header + addr helpers -------------------------------------------------

const perchPrefix = "X-Perch-"

func stripPerchHeaders(hdr http.Header) {
	for k := range hdr {
		if strings.HasPrefix(http.CanonicalHeaderKey(k), perchPrefix) {
			delete(hdr, k)
		}
	}
}

func injectPerchHeaders(hdr http.Header, id authz.Identity) {
	set := func(k, v string) {
		if v != "" {
			hdr.Set(k, v)
		}
	}
	set("X-Perch-Email", id.Email)
	set("X-Perch-User", id.User)
	set("X-Perch-Name", id.Name)
	set("X-Perch-Via", id.Via)
}

func bearerToken(r *http.Request) string {
	const p = "Bearer "
	a := r.Header.Get("Authorization")
	if len(a) > len(p) && strings.EqualFold(a[:len(p)], p) {
		return strings.TrimSpace(a[len(p):])
	}
	return ""
}

func isLoopback(remoteAddr string) bool {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func currentURL(r *http.Request) string {
	return "https://" + r.Host + r.URL.RequestURI()
}

// Interface guards.
var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
