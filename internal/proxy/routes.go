package proxy

import (
	"fmt"

	"github.com/rafe/perch/internal/api"
)

// Reaches the compiler routes. Public arrives via the Cloudflare tunnel (TLS at
// the edge) but is still host-routed and authz-gated here. Kept local so the
// pure compiler need not import policy.
const (
	reachPrivate = "private"
	reachTailnet = "tailnet"
	reachPublic  = "public"
)

// buildHTTP assembles the Caddy "http" and "tls" apps for the registered apps.
// M3 implements the private reach (*.perch.test) end-to-end: one HTTPS server
// with a host-matched route per app, a wildcard mkcert cert loaded from disk,
// and a plain-HTTP server that 308-redirects to HTTPS.
//
// Reaches other than private (tailnet, public) are added in M6/M7 and are
// skipped here.
func buildHTTP(apps []api.App, opts Options) (httpApp, tlsApp map[string]any, err error) {
	// Route private apps always; tailnet apps once the MagicDNS suffix is known
	// (tailscaled up); public apps once a public domain is configured (they reach
	// Caddy via the Cloudflare tunnel). All terminate on the shared HTTPS server.
	routable := make([]api.App, 0, len(apps))
	for _, a := range apps {
		switch reachOf(a) {
		case reachPrivate:
			routable = append(routable, a)
		case reachTailnet:
			if opts.TailnetSuffix != "" {
				routable = append(routable, a)
			}
		case reachPublic:
			if opts.PublicDomain != "" {
				routable = append(routable, a)
			}
		}
	}
	// The dashboard (home.<tld>) is an owner-only route to the in-process
	// server; it should be reachable even with zero registered apps.
	var homeRoute map[string]any
	if opts.DashboardPort != 0 {
		homeRoute = dashboardRoute(opts)
	}
	if len(routable) == 0 && homeRoute == nil {
		return nil, nil, nil
	}

	// Until the wildcard cert exists, we can't terminate TLS for *.perch.test.
	// Rather than bind a certless :443 (every handshake would fail), serve a
	// single helpful message on HTTP and leave HTTPS down until `perch doctor`
	// provisions the cert.
	if opts.WildcardCert == "" || opts.WildcardKey == "" {
		httpApp = map[string]any{"servers": map[string]any{
			"perch-http": map[string]any{
				"listen":          []any{listen(opts.httpPort())},
				"automatic_https": map[string]any{"disable": true},
				"routes":          []any{notBootstrappedRoute()},
			},
		}}
		return httpApp, nil, nil
	}

	routes := make([]any, 0, len(routable)+1)
	if homeRoute != nil {
		routes = append(routes, homeRoute)
	}
	for _, a := range routable {
		routes = append(routes, appRoute(a, opts))
	}

	perchServer := map[string]any{
		"listen":          []any{listen(opts.httpsPort())},
		"automatic_https": map[string]any{"disable": true}, // we manage certs + redirect
		// With automatic_https off, Caddy only terminates TLS on a listener
		// that has connection policies. The policy pins our loaded wildcard
		// (by tag) as the cert for every SNI on this server.
		"tls_connection_policies": []any{map[string]any{
			"certificate_selection": map[string]any{"any_tag": []any{"perch-wildcard"}},
		}},
		"routes": routes,
	}
	if opts.AccessLogPath != "" {
		perchServer["logs"] = map[string]any{"default_logger_name": "perchaccess"}
	}

	httpApp = map[string]any{"servers": map[string]any{
		"perch": perchServer,
		"perch-http": map[string]any{
			"listen":          []any{listen(opts.httpPort())},
			"automatic_https": map[string]any{"disable": true},
			"routes":          []any{redirectRoute()},
		},
	}}

	tlsApp = map[string]any{"certificates": map[string]any{
		"load_files": []any{map[string]any{
			"certificate": opts.WildcardCert,
			"key":         opts.WildcardKey,
			"tags":        []any{"perch-wildcard"},
		}},
	}}
	return httpApp, tlsApp, nil
}

// appRoute is the host-matched, terminal route for one app: the perch_authz
// gate (which strips inbound identity, authenticates, and injects the verified
// X-Perch-* headers) followed by the upstream — file_server for static apps,
// reverse_proxy to the loopback port for processes.
func appRoute(a api.App, opts Options) map[string]any {
	host := hostFor(a, opts)
	handle := []any{authzHandler(a, opts)}

	switch {
	case a.Static:
		handle = append(handle, map[string]any{
			"handler":     "file_server",
			"root":        a.Dir,
			"index_names": []any{"index.html"},
		})
	case a.Port == 0:
		// Registered but not running — give a clear message instead of a
		// connection-refused from a dead upstream.
		handle = append(handle, map[string]any{
			"handler":     "static_response",
			"status_code": 503,
			"body":        fmt.Sprintf("perch: %q is stopped. Run `perch up %s` (or `perch restart %s`).\n", a.Name, a.Name, a.Name),
		})
	default:
		handle = append(handle, reverseProxyHandler(a.Port))
	}

	return map[string]any{
		"match":    []any{map[string]any{"host": []any{host}}},
		"handle":   handle,
		"terminal": true,
	}
}

// dashboardRoute is the owner-only home.<tld> route to the in-process
// dashboard. It is gated like a private+me app, so only the owner (over
// loopback, or via OIDC) reaches it.
func dashboardRoute(opts Options) map[string]any {
	gate := map[string]any{"handler": "perch_authz", "access": "me", "reach": reachPrivate}
	if opts.OwnerEmail != "" {
		gate["owner"] = opts.OwnerEmail
	}
	if opts.AuthBase != "" {
		gate["auth_base"] = opts.AuthBase
	}
	return map[string]any{
		"match":    []any{map[string]any{"host": []any{"home." + privateTLD(opts)}}},
		"terminal": true,
		"handle": []any{
			gate,
			reverseProxyHandler(opts.DashboardPort),
		},
	}
}

// authzHandler emits the perch_authz middleware config for an app. The module
// strips inbound X-Perch-* itself, so no separate strip handler is needed. Token
// hashes and the allowlist are re-emitted on every recompile, so issuing or
// revoking a token (or editing the allowlist) takes effect on the next reload.
func authzHandler(a api.App, opts Options) map[string]any {
	h := map[string]any{
		"handler": "perch_authz",
		"access":  a.Access,
		"reach":   reachOf(a),
	}
	if opts.OwnerEmail != "" {
		h["owner"] = opts.OwnerEmail
	}
	if len(a.Allow) > 0 {
		h["allow"] = toAny(a.Allow)
	}
	if len(a.OpenPaths) > 0 {
		h["open_paths"] = toAny(a.OpenPaths)
	}
	if opts.AuthBase != "" {
		h["auth_base"] = opts.AuthBase
	}
	if len(a.TokenHashes) > 0 {
		h["token_hashes"] = toAny(a.TokenHashes)
	}
	return h
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func reverseProxyHandler(port int) map[string]any {
	return map[string]any{
		"handler":   "reverse_proxy",
		"upstreams": []any{map[string]any{"dial": fmt.Sprintf("127.0.0.1:%d", port)}},
	}
}

// redirectRoute permanently redirects all plain-HTTP traffic to HTTPS.
func redirectRoute() map[string]any {
	return map[string]any{
		"handle": []any{map[string]any{
			"handler":     "static_response",
			"status_code": 308,
			"headers":     map[string]any{"Location": []any{"https://{http.request.host}{http.request.uri}"}},
		}},
	}
}

func notBootstrappedRoute() map[string]any {
	return map[string]any{
		"handle": []any{map[string]any{
			"handler":     "static_response",
			"status_code": 503,
			"body":        "perch: TLS for *.perch.test is not set up yet. Run `perch doctor` to provision the local cert and DNS.\n",
		}},
	}
}

func listen(port int) string { return fmt.Sprintf(":%d", port) }

func privateTLD(opts Options) string {
	if opts.PrivateTLD != "" {
		return opts.PrivateTLD
	}
	return "perch.test"
}

// hostFor is the request host an app is matched on, by reach.
func hostFor(a api.App, opts Options) string {
	switch reachOf(a) {
	case reachTailnet:
		if opts.TailnetSuffix != "" {
			return a.Name + "." + opts.TailnetSuffix
		}
	case reachPublic:
		if opts.PublicDomain != "" {
			return a.Name + "." + opts.PublicDomain
		}
	}
	return a.Name + "." + privateTLD(opts)
}

// reachOf returns an app's reach, defaulting to private when unset.
func reachOf(a api.App) string {
	if a.Reach == "" {
		return reachPrivate
	}
	return a.Reach
}
