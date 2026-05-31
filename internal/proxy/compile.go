package proxy

import (
	"encoding/json"
	"fmt"

	"github.com/rafe/perch/internal/api"
)

// Options are the daemon-level (not per-app) inputs to the compiler: storage
// location, log level, and the cert/listener parameters for each reach. The
// daemon fills these from its config; tests construct them directly.
type Options struct {
	StorageRoot string // caddy data dir (certs, OCSP, etc.)
	LogLevel    string // caddy default logger level; default "ERROR"

	// Private reach (M3): a single mkcert-issued wildcard for *.perch.test.
	PrivateTLD   string
	WildcardCert string
	WildcardKey  string
	HTTPPort     int // default 80
	HTTPSPort    int // default 443

	// Tailnet reach (M6): the MagicDNS suffix, e.g. taild4b1e9.ts.net. Empty
	// when tailscaled is down — tailnet apps are then left unrouted.
	TailnetSuffix string

	// Auth (M5): forward-auth target and the owner identity.
	OwnerEmail string
	AuthBase   string // oauth2-proxy base URL, e.g. http://127.0.0.1:4180

	// Public reach (M7): apps on *.perch.dev arrive via the cloudflared tunnel.
	PublicDomain string

	// Observability (M9): the in-process dashboard's loopback port (home route)
	// and the file Caddy writes JSON access logs to (for the metrics tailer).
	DashboardPort int
	AccessLogPath string

	// Lazy start (M10): the in-process activator's loopback port. Stopped apps
	// route here so the first request wakes them; 0 disables lazy start (stopped
	// apps then show a notice instead).
	ActivatorPort int
}

// accessLogger is the Caddy logger name the perch server's access logs flow to.
const accessLogger = "http.log.access.perchaccess"

func (o Options) httpPort() int {
	if o.HTTPPort != 0 {
		return o.HTTPPort
	}
	return 80
}

func (o Options) httpsPort() int {
	if o.HTTPSPort != 0 {
		return o.HTTPSPort
	}
	return 443
}

func (o Options) logLevel() string {
	if o.LogLevel != "" {
		return o.LogLevel
	}
	return "ERROR"
}

// Compile turns the registered apps + options into a complete Caddy config as
// JSON bytes. It is pure (no Caddy import, no I/O) so its output can be
// golden-tested. Server.Apply is what actually loads the result.
//
// Invariants encoded here:
//   - admin is always disabled (we reconfigure in-process, never over HTTP);
//   - every app route reverse-proxies to 127.0.0.1:PORT (apps are loopback);
//   - inbound X-Perch-* headers are stripped before any identity is injected.
func Compile(apps []api.App, opts Options) ([]byte, error) {
	cfg := map[string]any{
		"admin":   map[string]any{"disabled": true},
		"logging": buildLogging(opts),
	}
	if opts.StorageRoot != "" {
		cfg["storage"] = map[string]any{
			"module": "file_system",
			"root":   opts.StorageRoot,
		}
	}

	apexApps := map[string]any{}
	httpApp, tlsApp, err := buildHTTP(apps, opts)
	if err != nil {
		return nil, err
	}
	if httpApp != nil {
		apexApps["http"] = httpApp
	}
	if tlsApp != nil {
		apexApps["tls"] = tlsApp
	}
	if len(apexApps) > 0 {
		cfg["apps"] = apexApps
	}

	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal caddy config: %w", err)
	}
	return b, nil
}

// buildLogging assembles Caddy's logging app: the quiet default logger, plus a
// dedicated JSON access log (excluded from default) when a path is configured.
func buildLogging(opts Options) map[string]any {
	def := map[string]any{"level": opts.logLevel()}
	logs := map[string]any{"default": def}
	if opts.AccessLogPath != "" {
		def["exclude"] = []any{accessLogger}
		logs["perchaccess"] = map[string]any{
			"level":   "INFO",
			"include": []any{accessLogger},
			"writer":  map[string]any{"output": "file", "filename": opts.AccessLogPath},
			"encoder": map[string]any{"format": "json"},
		}
	}
	return map[string]any{"logs": logs}
}
