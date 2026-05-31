// Package authz holds the per-request access decision for perch: given a
// request's policy and verified auth inputs, decide allow / deny / challenge
// and the identity to inject. It is pure (no HTTP, no Caddy) so every branch of
// the security model is exhaustively unit-testable. The Caddy module in
// internal/proxy/authz gathers the inputs (forward-auth, bearer check, remote
// addr) and applies the result.
//
// Authentication is never implemented here — verified identity arrives as an
// input (from oauth2-proxy or a validated token). This package only decides
// authorization, which is deliberately separate from authentication.
package authz

import (
	"path"
	"strings"
)

// Decision is the outcome for one request.
type Decision int

const (
	Deny      Decision = iota // 403: authenticated-but-not-allowed, or no way to auth
	Allow                     // forward upstream with Identity injected
	Challenge                 // start the OIDC login flow (redirect)
)

func (d Decision) String() string {
	switch d {
	case Allow:
		return "allow"
	case Challenge:
		return "challenge"
	default:
		return "deny"
	}
}

// Via values record how identity was established (the X-Perch-Via header).
const (
	ViaLoopback = "loopback"
	ViaOIDC     = "oidc"
	ViaTailnet  = "tailnet"
	ViaToken    = "token"
	ViaOpen     = "open"
)

// Identity is what gets stamped onto the upstream request when allowed.
type Identity struct {
	Email string
	User  string
	Name  string
	Via   string
}

// Request bundles the policy plus the verified auth inputs for one HTTP request.
type Request struct {
	// Policy (from the app's record / compiler).
	Access    string
	Owner     string
	Allow     []string
	OpenPaths []string
	Reach     string

	// Request shape.
	Path         string
	FromLoopback bool // connection originated from 127.0.0.1/::1

	// Auth inputs (already verified by the caller).
	OIDCConfigured bool   // an oauth2-proxy base URL is available
	BearerValid    bool   // a presented bearer matched a live token hash
	Authenticated  bool   // identity confirmed (oauth2-proxy session or tailnet whois)
	VerifiedEmail  string // verified email ("" if none)
	VerifiedUser   string // preferred username, if any
	VerifiedName   string // display name, if any
	VerifiedVia    string // how it was verified: ViaOIDC (default) or ViaTailnet
}

// Decide returns the access decision and, when Allow, the identity to inject.
//
// Order matters and encodes the model:
//  1. open_paths — auth-exempt globs, no identity;
//  2. access=open — public, identity passed through if present;
//  3. valid bearer token — machine identity (any app that has tokens);
//  4. access=service-token with no valid token — deny;
//  5. private + me + from loopback — owner trust, no OIDC (invariant);
//  6. otherwise require OIDC: challenge if unauthenticated, then enforce
//     me / allowlist / tailnet against the verified email.
func Decide(r Request) (Decision, Identity) {
	if matchAny(r.OpenPaths, r.Path) {
		return Allow, Identity{Via: ViaOpen}
	}

	if r.Access == "open" {
		if r.Authenticated {
			return Allow, verifiedIdentity(r)
		}
		return Allow, Identity{Via: ViaOpen}
	}

	// A deliberately-issued, live token authenticates machine access to this
	// app regardless of its human access mode.
	if r.BearerValid {
		return Allow, Identity{User: "service-token", Via: ViaToken}
	}
	if r.Access == "service-token" {
		return Deny, Identity{} // bearer required, none valid
	}

	// Loopback trust: a private app is reachable on its host only over loopback,
	// so a loopback connection to a private+me app is the owner. This holds even
	// when OIDC is configured — private+me deliberately skips the login flow.
	if r.Reach == "private" && r.Access == "me" && r.FromLoopback {
		return Allow, Identity{
			Email: r.Owner,
			User:  localPart(r.Owner),
			Via:   ViaLoopback,
		}
	}

	// Everything else needs a verified identity. Tailnet reach supplies one via
	// whois (Authenticated already true, no OIDC); other reaches authenticate
	// through OIDC. An unauthenticated caller is challenged when OIDC is
	// available, else denied (e.g. a non-loopback hit on a private app).
	if !r.Authenticated {
		if r.OIDCConfigured {
			return Challenge, Identity{}
		}
		return Deny, Identity{}
	}

	switch r.Access {
	case "me":
		if eqFold(r.VerifiedEmail, r.Owner) {
			return Allow, verifiedIdentity(r)
		}
		return Deny, Identity{}
	case "allowlist":
		if containsFold(r.Allow, r.VerifiedEmail) {
			return Allow, verifiedIdentity(r)
		}
		return Deny, Identity{}
	case "tailnet":
		// Any authenticated tailnet user is allowed; identity came from whois.
		return Allow, verifiedIdentity(r)
	default:
		return Deny, Identity{}
	}
}

// verifiedIdentity builds the injected identity from the verified inputs,
// stamping the via-marker for how it was established (OIDC by default, tailnet
// when whois resolved it).
func verifiedIdentity(r Request) Identity {
	user := r.VerifiedUser
	if user == "" {
		user = localPart(r.VerifiedEmail)
	}
	via := r.VerifiedVia
	if via == "" {
		via = ViaOIDC
	}
	return Identity{
		Email: r.VerifiedEmail,
		User:  user,
		Name:  r.VerifiedName,
		Via:   via,
	}
}

// matchAny reports whether reqPath matches any glob (path.Match semantics).
func matchAny(globs []string, reqPath string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, reqPath); ok {
			return true
		}
		// Allow a prefix glob like "/public/*" to also match "/public".
		if strings.HasSuffix(g, "/*") && reqPath == strings.TrimSuffix(g, "/*") {
			return true
		}
	}
	return false
}

func localPart(email string) string {
	if i := strings.IndexByte(email, '@'); i > 0 {
		return email[:i]
	}
	return email
}

func eqFold(a, b string) bool { return a != "" && strings.EqualFold(a, b) }

func containsFold(xs []string, want string) bool {
	for _, x := range xs {
		if eqFold(want, x) {
			return true
		}
	}
	return false
}
