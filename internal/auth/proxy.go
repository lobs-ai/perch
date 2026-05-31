package auth

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"sync"
	"syscall"

	"github.com/rafe/perch/internal/config"
)

// Proxy supervises the oauth2-proxy subprocess. It is intentionally simple
// (no health/restart yet — M10 hardens it); the daemon starts it when the oauth
// scope is configured and the binary is installed, and stops it on shutdown.
type Proxy struct {
	log *slog.Logger

	mu      sync.Mutex
	cmd     *exec.Cmd
	logFile *os.File
}

// NewProxy returns an unstarted Proxy.
func NewProxy(log *slog.Logger) *Proxy {
	if log == nil {
		log = slog.Default()
	}
	return &Proxy{log: log}
}

// Available reports whether the oauth2-proxy binary is on PATH.
func Available() bool {
	_, err := exec.LookPath("oauth2-proxy")
	return err == nil
}

// Start launches oauth2-proxy with s. It is a no-op if already running.
func (p *Proxy) Start(s Settings) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd != nil {
		return nil
	}
	if !Available() {
		return fmt.Errorf("oauth2-proxy not installed (brew install oauth2-proxy)")
	}
	logPath := config.AppLog("oauth2-proxy")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open oauth2-proxy log: %w", err)
	}
	c := exec.Command("oauth2-proxy", s.Args()...)
	c.Stdout = f
	c.Stderr = f
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := c.Start(); err != nil {
		f.Close()
		return fmt.Errorf("start oauth2-proxy: %w", err)
	}
	p.cmd = c
	p.logFile = f
	p.log.Info("oauth2-proxy started", "pid", c.Process.Pid, "listen", s.Listen)
	return nil
}

// Stop terminates the oauth2-proxy process group.
func (p *Proxy) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd == nil || p.cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
	_, _ = p.cmd.Process.Wait()
	if p.logFile != nil {
		p.logFile.Close()
	}
	p.cmd = nil
	p.logFile = nil
}
