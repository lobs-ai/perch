// Package cloudflare supervises a Cloudflare named tunnel (cloudflared) that
// brings *.perch.dev traffic to the local embedded Caddy. TLS is terminated at
// the Cloudflare edge; the tunnel forwards to Caddy over loopback. We run the
// token-based form — the tunnel's public hostname → service ingress is
// configured once in the Cloudflare dashboard (or via API), and perch just
// keeps the connector alive.
//
// This is the ingress half of public reach; authorization is still perch's
// authz gate (default access=me → Google OIDC), so a public app is safe behind
// login by default. Everything here needs a Cloudflare account + the perch.dev
// zone, so the live path is an explicit, operator-run bootstrap.
package cloudflare

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"sync"
	"syscall"

	"github.com/rafe/perch/internal/config"
)

// Scope is the secret scope holding the tunnel credentials.
const Scope = "cloudflare"

// KeyTunnelToken is the connector token from `cloudflared tunnel token <name>`
// (or the dashboard). With it, cloudflared needs no local config file.
const KeyTunnelToken = "TUNNEL_TOKEN"

// Args builds the cloudflared argument vector for a token-run tunnel.
func Args(token string) []string {
	return []string{"tunnel", "--no-autoupdate", "run", "--token", token}
}

// Available reports whether the cloudflared binary is installed.
func Available() bool {
	_, err := exec.LookPath("cloudflared")
	return err == nil
}

// Tunnel supervises the cloudflared connector subprocess.
type Tunnel struct {
	log *slog.Logger

	mu      sync.Mutex
	cmd     *exec.Cmd
	logFile *os.File
}

// New returns an unstarted Tunnel.
func New(log *slog.Logger) *Tunnel {
	if log == nil {
		log = slog.Default()
	}
	return &Tunnel{log: log}
}

// Start launches cloudflared with the connector token. No-op if already running.
func (t *Tunnel) Start(token string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cmd != nil {
		return nil
	}
	if !Available() {
		return fmt.Errorf("cloudflared not installed (brew install cloudflared)")
	}
	f, err := os.OpenFile(config.AppLog("cloudflared"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open cloudflared log: %w", err)
	}
	c := exec.Command("cloudflared", Args(token)...)
	c.Stdout = f
	c.Stderr = f
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := c.Start(); err != nil {
		f.Close()
		return fmt.Errorf("start cloudflared: %w", err)
	}
	t.cmd = c
	t.logFile = f
	t.log.Info("cloudflared tunnel started", "pid", c.Process.Pid)
	return nil
}

// Stop terminates the cloudflared process group.
func (t *Tunnel) Stop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cmd == nil || t.cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-t.cmd.Process.Pid, syscall.SIGTERM)
	_, _ = t.cmd.Process.Wait()
	if t.logFile != nil {
		t.logFile.Close()
	}
	t.cmd = nil
	t.logFile = nil
}
