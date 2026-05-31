// Package proxy programs the embedded Caddy server in-process. It is the only
// package that imports Caddy: everything else produces or consumes the
// JSON-serialisable config that Compile emits, which keeps the policy
// compiler pure and golden-testable. Server.Apply is the single shim that
// hands a config to the live Caddy via caddy.Load.
package proxy

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/caddyserver/caddy/v2"
)

// Server owns the lifecycle of the embedded Caddy instance.
type Server struct {
	log *slog.Logger

	mu      sync.Mutex
	booted  bool
	lastErr error
	last    []byte // last config JSON applied (for diffing / debug)
}

// New returns an un-booted server. Boot must be called before Apply.
func New(log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	return &Server{log: log}
}

// Boot starts Caddy with an empty (no-route) configuration. Admin is disabled:
// we reconfigure in-process via Apply, never over an HTTP admin endpoint.
func (s *Server) Boot(opts Options) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.booted {
		return nil
	}
	cfg, err := Compile(nil, opts)
	if err != nil {
		return fmt.Errorf("compile boot config: %w", err)
	}
	if err := caddy.Load(cfg, true); err != nil {
		s.lastErr = err
		return fmt.Errorf("caddy boot: %w", err)
	}
	s.booted = true
	s.last = cfg
	s.log.Info("caddy booted (embedded, admin disabled)")
	return nil
}

// Apply hot-reloads Caddy with a freshly compiled config. Safe to call on
// every registry change; Caddy diffs and reloads gracefully.
func (s *Server) Apply(cfgJSON []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dumpConfig(cfgJSON)
	if err := caddy.Load(cfgJSON, false); err != nil {
		s.lastErr = err
		return fmt.Errorf("caddy reload: %w", err)
	}
	s.booted = true
	s.last = cfgJSON
	s.lastErr = nil
	return nil
}

// dumpConfig writes the last-applied config to a temp file when PERCH_DEBUG is
// set, for inspecting what Caddy was handed (admin is disabled, so this is the
// only window into the live config).
func dumpConfig(cfgJSON []byte) {
	if os.Getenv("PERCH_DEBUG") == "" {
		return
	}
	_ = os.WriteFile(filepath.Join(os.TempDir(), "perch-caddy-last.json"), cfgJSON, 0o600)
}

// Stop tears down the embedded Caddy instance.
func (s *Server) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.booted {
		return nil
	}
	s.booted = false
	if err := caddy.Stop(); err != nil {
		return fmt.Errorf("caddy stop: %w", err)
	}
	return nil
}

// Status is a one-word health string for GET /v1/health.
func (s *Server) Status() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case !s.booted:
		return "down"
	case s.lastErr != nil:
		return "error: " + s.lastErr.Error()
	default:
		return "ok"
	}
}
