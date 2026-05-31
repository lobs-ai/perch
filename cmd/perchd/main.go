// Command perchd is the perch daemon. It embeds Caddy as a library, owns
// the SQLite registry and the process supervisor, and serves the /v1 control
// API over a unix socket. The perch CLI is its only client.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	// Register Caddy's standard module set (reverse_proxy, file_server, tls
	// loaders, matchers, …). Without this blank import the compiled routes
	// reference modules that aren't linked in.
	_ "github.com/caddyserver/caddy/v2/modules/standard"

	// Register perch's custom authz handler (http.handlers.perch_authz) so the
	// compiled routes can reference it.
	_ "github.com/rafe/perch/internal/proxy/authz"

	"github.com/rafe/perch/internal/activator"
	"github.com/rafe/perch/internal/auth"
	"github.com/rafe/perch/internal/cloudflare"
	"github.com/rafe/perch/internal/config"
	"github.com/rafe/perch/internal/daemon"
	"github.com/rafe/perch/internal/dashboard"
	"github.com/rafe/perch/internal/metrics"
	"github.com/rafe/perch/internal/proxy"
	"github.com/rafe/perch/internal/registry"
	"github.com/rafe/perch/internal/secrets"
	"github.com/rafe/perch/internal/supervisor"
	"github.com/rafe/perch/internal/tailnet"
)

var version = "0.1.0-dev"

func main() {
	if err := run(); err != nil {
		slog.Error("perchd exited with error", "err", err)
		os.Exit(1)
	}
}

func run() error {
	log := newLogger()
	slog.SetDefault(log)

	if err := config.EnsureDirs(); err != nil {
		return err
	}

	// Open the encrypted keystore (generates the age key on first run). It also
	// holds the oauth scope that configures the OIDC edge below.
	sec, err := secrets.Open(config.AgeKeyPath(), config.SecretsDir())
	if err != nil {
		return err
	}

	// Bring up the OIDC edge (oauth2-proxy) when the oauth scope is populated and
	// the binary is installed. AuthBase, once set, makes the authz compiler emit
	// forward-auth for non-loopback reaches. PERCH_AUTH_BASE overrides for tests.
	oauthProxy := auth.NewProxy(log)
	authBase := os.Getenv("PERCH_AUTH_BASE")
	if authBase == "" {
		if env, rerr := sec.Resolve([]string{auth.OAuthScope}); rerr == nil {
			redirect := "https://" + config.AuthHost + "/oauth2/callback"
			if s, ok := auth.SettingsFromEnv(env, "."+config.PublicDomain, redirect); ok && auth.Available() {
				if err := oauthProxy.Start(s); err != nil {
					log.Warn("oauth2-proxy did not start; OIDC reaches disabled", "err", err)
				} else {
					authBase = s.AuthBase()
				}
			}
		}
	}
	defer oauthProxy.Stop()

	// Bring up the Cloudflare tunnel (public reach ingress) when the cloudflare
	// scope holds a connector token and cloudflared is installed. TLS terminates
	// at the CF edge; the tunnel forwards *.perch.dev to this Caddy.
	cfTunnel := cloudflare.New(log)
	if env, rerr := sec.Resolve([]string{cloudflare.Scope}); rerr == nil {
		if tok := env[cloudflare.KeyTunnelToken]; tok != "" && cloudflare.Available() {
			if err := cfTunnel.Start(tok); err != nil {
				log.Warn("cloudflared did not start; public reach unavailable", "err", err)
			}
		}
	}
	defer cfTunnel.Stop()

	// Compiler options are shared between the initial Caddy boot and every
	// later recompile, so the base config (storage, ports, TLDs) stays stable.
	// HTTP/HTTPS ports default to 80/443 (perchd is the sole ingress) but can be
	// overridden — e.g. to high ports for a non-root dev run.
	compileOpts := proxy.Options{
		StorageRoot:  config.CaddyData(),
		PrivateTLD:   config.PrivateTLD,
		PublicDomain: config.PublicDomain,
		HTTPPort:     envPort("PERCH_HTTP_PORT", 80),
		HTTPSPort:    envPort("PERCH_HTTPS_PORT", 443),
		// Owner identity for the access model (me/loopback); AuthBase drives the
		// OIDC forward-auth for tailnet/public reaches.
		OwnerEmail: os.Getenv("PERCH_OWNER"),
		AuthBase:   authBase,
	}
	// If tailscaled is up, learn the MagicDNS suffix so tailnet apps route to
	// name.<suffix>. Absent/down → tailnet apps stay unrouted (private still works).
	if st, terr := tailnet.GetStatus(); terr == nil && st.Up {
		compileOpts.TailnetSuffix = st.Suffix
		log.Info("tailnet up", "suffix", st.Suffix, "self", st.SelfDNS)
	}

	// Dashboard (M9): allocate its loopback port now so the compiled home route
	// points at it; we serve on it once the control plane exists. Caddy writes
	// JSON access logs to a file the metrics tailer reads.
	dashLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer dashLn.Close()
	compileOpts.DashboardPort = dashLn.Addr().(*net.TCPAddr).Port
	compileOpts.AccessLogPath = config.AccessLogPath()

	// Activator (M10): the loopback front door for lazy start. Stopped apps are
	// routed here; the first request wakes them.
	actLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer actLn.Close()
	compileOpts.ActivatorPort = actLn.Addr().(*net.TCPAddr).Port

	// Load the mkcert wildcard only if `perch doctor` has provisioned it; the
	// compiler serves a bootstrap notice until then.
	if fileExists(config.WildcardCertPath()) && fileExists(config.WildcardKeyPath()) {
		compileOpts.WildcardCert = config.WildcardCertPath()
		compileOpts.WildcardKey = config.WildcardKeyPath()
	} else {
		log.Warn("no *.perch.test wildcard cert yet; run `perch doctor` to enable HTTPS",
			"cert", config.WildcardCertPath())
	}

	// Open the durable registry.
	reg, err := registry.Open(config.DBPath())
	if err != nil {
		return err
	}
	defer reg.Close()

	// Boot the embedded Caddy (no routes yet; routes are compiled and applied
	// as apps register, from M3 on).
	px := proxy.New(log)
	if err := px.Boot(compileOpts); err != nil {
		return err
	}

	// The supervisor runs and watches app processes. Its status callback writes
	// straight to the registry; a not-found error just means the app was
	// removed mid-flight, which is benign.
	sup := supervisor.New(supervisor.Options{
		Log: log,
		OnStatus: func(name, status string, pid int) {
			if err := reg.SetStatus(name, status, pid); err != nil {
				log.Debug("status update skipped", "app", name, "status", status, "err", err)
			}
		},
	})

	ctrl := daemon.NewControl(daemon.ControlOptions{
		Log:     log,
		Reg:     reg,
		Proxy:   px,
		Compile: compileOpts,
		Sup:     sup,
		Sec:     sec,
	})

	// Observability: tail Caddy's access log into per-app metrics, and serve the
	// dashboard (read by the home.<tld> route) on the port reserved above.
	agg := metrics.New()
	stopMetrics := make(chan struct{})
	go agg.Tail(config.AccessLogPath(), stopMetrics)
	defer close(stopMetrics)

	dashInfo := dashboard.Info{Version: version, Started: time.Now()}
	dashSrv := &http.Server{Handler: dashboard.Handler(ctrl, agg, dashInfo), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := dashSrv.Serve(dashLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Warn("dashboard server stopped", "err", err)
		}
	}()
	defer dashSrv.Close()

	// Activator front door for lazy start.
	suffixes := []string{config.PrivateTLD, config.PublicDomain}
	if compileOpts.TailnetSuffix != "" {
		suffixes = append(suffixes, compileOpts.TailnetSuffix)
	}
	actSrv := &http.Server{
		Handler:           activator.New(ctrl, suffixes, log),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := actSrv.Serve(actLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Warn("activator server stopped", "err", err)
		}
	}()
	defer actSrv.Close()

	// Idle reaper (M10): stop ready apps with no recent traffic. Disabled unless
	// PERCH_IDLE is set (e.g. "30m").
	if idle := parseIdle(os.Getenv("PERCH_IDLE")); idle > 0 {
		stopReaper := make(chan struct{})
		go runReaper(ctrl, agg, idle, stopReaper, log)
		defer close(stopReaper)
		log.Info("idle reaper on", "after", idle.String())
	}

	d := daemon.New(daemon.Options{
		Log:     log,
		Proxy:   px,
		Version: version,
		Control: ctrl,
	})

	// Bind the control socket. Remove a stale socket first; the pidfile is the
	// real double-start guard (written below).
	_ = os.Remove(config.Socket())
	ln, err := net.Listen("unix", config.Socket())
	if err != nil {
		return err
	}
	if err := os.Chmod(config.Socket(), 0o600); err != nil {
		log.Warn("chmod socket", "err", err)
	}

	if err := os.WriteFile(config.PidFile(), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		return err
	}
	defer os.Remove(config.PidFile())
	defer os.Remove(config.Socket())

	srv := &http.Server{
		Handler:           d.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	serveErr := make(chan error, 1)
	go func() {
		log.Info("perchd listening", "socket", config.Socket(), "version", version)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
	}()

	// Wait for a termination signal or a fatal serve error.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case s := <-sig:
		log.Info("shutting down", "signal", s.String())
	case err := <-serveErr:
		log.Error("serve failed", "err", err)
		_ = px.Stop()
		return err
	}

	// Graceful shutdown: stop accepting control requests, stop supervised app
	// processes, then tear down Caddy.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Warn("api shutdown", "err", err)
	}
	sup.StopAll()
	if err := px.Stop(); err != nil {
		log.Warn("caddy stop", "err", err)
	}
	log.Info("perchd stopped")
	return nil
}

// parseIdle reads the PERCH_IDLE duration; 0/invalid disables the reaper.
func parseIdle(s string) time.Duration {
	if s == "" {
		return 0
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0
	}
	return d
}

// runReaper periodically stops ready apps with no recent traffic.
func runReaper(ctrl *daemon.Control, agg *metrics.Aggregator, idle time.Duration, stop <-chan struct{}, log *slog.Logger) {
	interval := idle / 3
	if interval < 10*time.Second {
		interval = 10 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			cutoff := time.Now().Add(-idle)
			active := map[string]bool{}
			for host, st := range agg.Snapshot() {
				if st.LastSeenUnix >= cutoff.Unix() {
					active[host] = true
				}
			}
			for _, name := range ctrl.IdleApps(active, cutoff) {
				if err := ctrl.Stop(name); err != nil {
					log.Warn("idle stop failed", "app", name, "err", err)
				} else {
					log.Info("stopped idle app", "app", name)
				}
			}
		}
	}
}

func envPort(name string, def int) int {
	if v := os.Getenv(name); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 65535 {
			return n
		}
	}
	return def
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func newLogger() *slog.Logger {
	level := slog.LevelInfo
	if os.Getenv("PERCH_DEBUG") != "" {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}
