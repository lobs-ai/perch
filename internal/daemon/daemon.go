// Package daemon is the perchd control plane: it wires the registry,
// supervisor, secrets store and embedded Caddy together and exposes them as
// the versioned /v1 JSON API over a unix socket. Handlers are split across
// files by concern (health here, apps.go, secrets.go, …); Handler() registers
// them all.
package daemon

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/rafe/perch/internal/api"
	"github.com/rafe/perch/internal/proxy"
)

// Daemon holds the shared dependencies. Fields are added as milestones land
// (registry M1, supervisor M2, secrets M4).
type Daemon struct {
	log     *slog.Logger
	proxy   *proxy.Server
	version string
	started time.Time

	ctrl *Control // nil until M1 wires the registry/supervisor/secrets

	mu sync.Mutex // guards recompile/apply ordering
}

// Options carries the daemon's dependencies. They grow per milestone.
type Options struct {
	Log     *slog.Logger
	Proxy   *proxy.Server
	Version string
	Control *Control
}

// New constructs a Daemon. Control may be nil during early milestones.
func New(o Options) *Daemon {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Daemon{
		log:     o.Log,
		proxy:   o.Proxy,
		version: o.Version,
		started: time.Now(),
		ctrl:    o.Control,
	}
}

// Handler builds the HTTP router for the /v1 API. Each milestone's
// registerX method adds its routes to the mux.
func (d *Daemon) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", d.handleHealth)
	d.registerRoutes(mux) // grown per milestone in routes_*.go
	return logRequests(d.log, mux)
}

func (d *Daemon) handleHealth(w http.ResponseWriter, r *http.Request) {
	h := api.Health{
		OK:      true,
		Version: d.version,
		Caddy:   "down",
		Uptime:  time.Since(d.started).Round(time.Second).String(),
		PID:     os.Getpid(),
	}
	if d.proxy != nil {
		h.Caddy = d.proxy.Status()
	}
	h.HTTPSPort = 443
	if d.ctrl != nil {
		h.Apps, h.Running = d.ctrl.counts()
		if d.ctrl.opts.HTTPSPort != 0 {
			h.HTTPSPort = d.ctrl.opts.HTTPSPort
		}
	}
	writeJSON(w, http.StatusOK, h)
}

// registerRoutes is extended per milestone (apps, secrets, tokens, doctor).
// In M0 there is nothing beyond health; routes that need the control plane are
// added here as each milestone lands.
func (d *Daemon) registerRoutes(mux *http.ServeMux) {
	if d.ctrl == nil {
		return
	}
	d.registerApps(mux)    // M1 (apps CRUD); M2 adds actions + logs
	d.registerTokens(mux)  // M5 (service tokens) — before {action} wildcard
	d.registerDoctor(mux)  // M3 (env checks + fix hints)
	d.registerSecrets(mux) // M4 (encrypted keystore)
}

// --- HTTP helpers ----------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, api.Error{Error: msg})
}

// logRequests is light access logging for the control socket (not app traffic).
func logRequests(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r)
		log.Debug("api", "method", r.Method, "path", r.URL.Path,
			"status", sw.status, "dur", time.Since(start).Round(time.Millisecond).String())
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) {
	w.status = c
	w.ResponseWriter.WriteHeader(c)
}

// Flush exposes the underlying flusher for streaming endpoints (logs -f).
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
