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
// Each app is host-routed and authz-gated on the shared HTTPS server, with a
// wildcard mkcert cert loaded from disk and a plain-HTTP server that
// 308-redirects to HTTPS. An app may be bound to several reaches at once
// (multi-binding) — one route per (reach, host) is emitted.
func buildHTTP(apps []api.App, opts Options) (httpApp, tlsApp map[string]any, err error) {
	// One route per routable binding. private routes always; tailnet once the
	// MagicDNS suffix is known; public once a public domain is configured.
	routes := make([]any, 0, len(apps))
	for _, a := range apps {
		for _, reach := range bindingReaches(a) {
			if reachRoutable(reach, opts) {
				routes = append(routes, appRouteForReach(a, reach, opts))
			}
		}
	}
	// The dashboard (home.<tld>) is an owner-only route to the in-process
	// server; it should be reachable even with zero registered apps.
	var homeRoute map[string]any
	if opts.DashboardPort != 0 {
		homeRoute = dashboardRoute(opts)
	}
	if len(routes) == 0 && homeRoute == nil {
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

	if homeRoute != nil {
		routes = append([]any{homeRoute}, routes...)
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
			"routes":          []any{redirectRoute(opts)},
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

// appRouteForReach is the host-matched, terminal route for one app on one
// reach: the perch_authz gate (which strips inbound identity, authenticates for
// that reach, and injects the verified X-Perch-* headers) followed by the
// upstream — file_server for static apps, reverse_proxy to the loopback port
// for processes (or the activator when stopped).
func appRouteForReach(a api.App, reach string, opts Options) map[string]any {
	host := hostForReach(a.Name, reach, opts)
	handle := []any{authzHandlerForReach(a, reach, opts)}

	switch {
	case a.Static:
		handle = append(handle, map[string]any{
			"handler":     "file_server",
			"root":        a.Dir,
			"index_names": []any{"index.html"},
		})
	case a.Port == 0:
		// Registered but not running. With lazy start, route to the activator so
		// the first request wakes it; otherwise show a clear notice.
		if opts.ActivatorPort != 0 {
			handle = append(handle, reverseProxyHandler(opts.ActivatorPort))
		} else {
			handle = append(handle, map[string]any{
				"handler":     "static_response",
				"status_code": 503,
				"body":        fmt.Sprintf("perch: %q is stopped. Run `perch up %s` (or `perch restart %s`).\n", a.Name, a.Name, a.Name),
			})
		}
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

// authzHandlerForReach emits the perch_authz middleware config for an app on a
// given reach. The module strips inbound X-Perch-* itself, so no separate strip
// handler is needed. Token hashes and the allowlist are re-emitted on every
// recompile, so issuing/revoking a token (or editing the allowlist) takes
// effect on the next reload.
func authzHandlerForReach(a api.App, reach string, opts Options) map[string]any {
	h := map[string]any{
		"handler": "perch_authz",
		"access":  a.Access,
		"reach":   reach,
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
	if a.Reauth != "" {
		h["reauth"] = a.Reauth // step-up freshness window (enforced on the OIDC path)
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

// redirectRoute permanently redirects all plain-HTTP traffic to HTTPS. In dev
// mode HTTPS lives on a non-standard port, so the redirect target carries it
// ({http.request.host} is the hostname without port).
func redirectRoute(opts Options) map[string]any {
	loc := "https://{http.request.host}{http.request.uri}"
	if p := opts.httpsPort(); p != 443 {
		loc = fmt.Sprintf("https://{http.request.host}:%d{http.request.uri}", p)
	}
	return map[string]any{
		"handle": []any{map[string]any{
			"handler":     "static_response",
			"status_code": 308,
			"headers":     map[string]any{"Location": []any{loc}},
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

// hostForReach is the request host an app is matched on for a given reach.
func hostForReach(name, reach string, opts Options) string {
	switch reach {
	case reachTailnet:
		if opts.TailnetSuffix != "" {
			return name + "." + opts.TailnetSuffix
		}
	case reachPublic:
		if opts.PublicDomain != "" {
			return name + "." + opts.PublicDomain
		}
	}
	return name + "." + privateTLD(opts)
}

// bindingReaches lists the reaches an app is bound to: its explicit Bindings, or
// its single Reach (default private) when none are set.
func bindingReaches(a api.App) []string {
	if len(a.Bindings) > 0 {
		return a.Bindings
	}
	return []string{reachOf(a)}
}

// reachRoutable reports whether a reach can be host-routed now: private always;
// tailnet once the MagicDNS suffix is known; public once a public domain exists.
func reachRoutable(reach string, opts Options) bool {
	switch reach {
	case reachPrivate:
		return true
	case reachTailnet:
		return opts.TailnetSuffix != ""
	case reachPublic:
		return opts.PublicDomain != ""
	default:
		return false
	}
}

// reachOf returns an app's reach, defaulting to private when unset.
func reachOf(a api.App) string {
	if a.Reach == "" {
		return reachPrivate
	}
	return a.Reach
}
