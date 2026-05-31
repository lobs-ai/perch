// Package supervisor runs and watches app processes. It allocates a loopback
// port, starts the child with the perch env contract, captures its output to a
// per-app log file, health-checks it, enforces the loopback-only invariant, and
// restarts it on crash with capped backoff. Static apps have no process and are
// never handed to the supervisor.
//
// Security invariant #1 (apps bind 127.0.0.1 only) is enforced here two ways:
// the command line is rejected if it explicitly binds 0.0.0.0, and once the
// port is open the actual listening socket is inspected (best-effort, via lsof)
// and the app is failed if it bound a non-loopback address.
package supervisor

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"

	"github.com/rafe/perch/internal/api"
	"github.com/rafe/perch/internal/detect"
)

// StatusFunc is called by the supervisor as an app's health changes. The
// control plane wires it to the registry. status is one of the registry status
// constants; pid is 0 when there is no live process.
type StatusFunc func(name, status string, pid int)

// Options configure a Supervisor.
type Options struct {
	Log      *slog.Logger
	OnStatus StatusFunc // status transitions (may be nil in tests)
}

// Supervisor owns the set of running app processes.
type Supervisor struct {
	log      *slog.Logger
	onStatus StatusFunc

	mu    sync.Mutex
	procs map[string]*process
}

// New constructs a Supervisor.
func New(o Options) *Supervisor {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.OnStatus == nil {
		o.OnStatus = func(string, string, int) {}
	}
	return &Supervisor{log: o.Log, onStatus: o.OnStatus, procs: map[string]*process{}}
}

// Start launches app and begins supervising it, returning the assigned loopback
// port and the child pid. It returns once the process is spawned; the health
// check runs asynchronously and drives the status callback to ready/unhealthy.
// env carries resolved secrets (M4) merged onto the base contract.
func (s *Supervisor) Start(app api.App, env map[string]string) (port, pid int, err error) {
	spec, err := detect.Detect(app.Dir, app.Run)
	if err != nil {
		return 0, 0, err
	}
	if spec.Static {
		// Static apps are served by Caddy; they should never reach the
		// supervisor. Treat as a no-op rather than spawning anything.
		return 0, 0, nil
	}
	if addr := bindsNonLoopback(spec.Command); addr != "" {
		return 0, 0, fmt.Errorf("refusing to start %q: command binds %s, not loopback (invariant: apps bind 127.0.0.1 only)", app.Name, addr)
	}

	// Stop any prior instance first so a re-up is clean.
	_ = s.Stop(app.Name)

	port = app.Port
	if port == 0 {
		port, err = freeLoopbackPort()
		if err != nil {
			return 0, 0, fmt.Errorf("allocate port: %w", err)
		}
	}

	p := &process{
		name: app.Name,
		app:  app,
		spec: spec,
		port: port,
		env:  env,
		log:  s.log,
		sup:  s,
		done: make(chan struct{}),
	}
	if err := p.launch(); err != nil {
		return 0, 0, err
	}

	s.mu.Lock()
	s.procs[app.Name] = p
	s.mu.Unlock()

	go p.supervise()
	return p.port, p.pid(), nil
}

// Restart stops then starts app. It satisfies the control plane's interface;
// behaviourally identical to Stop followed by Start.
func (s *Supervisor) Restart(app api.App, env map[string]string) (port, pid int, err error) {
	_ = s.Stop(app.Name)
	return s.Start(app, env)
}

// Stop terminates an app's process group and waits for supervision to unwind.
// It is a no-op for unknown/static apps.
func (s *Supervisor) Stop(name string) error {
	s.mu.Lock()
	p := s.procs[name]
	delete(s.procs, name)
	s.mu.Unlock()
	if p == nil {
		return nil
	}
	p.terminate()
	return nil
}

// Logs returns a reader over the app's captured output. follow keeps the stream
// open and tails new output until the reader is closed.
func (s *Supervisor) Logs(name string, follow bool) (io.ReadCloser, error) {
	return openLog(name, follow)
}

// StopAll terminates every supervised process. Called on daemon shutdown so no
// child is orphaned.
func (s *Supervisor) StopAll() {
	s.mu.Lock()
	names := make([]string, 0, len(s.procs))
	for name := range s.procs {
		names = append(names, name)
	}
	s.mu.Unlock()
	for _, name := range names {
		_ = s.Stop(name)
	}
}

// bindsNonLoopback returns a non-loopback bind address found literally in the
// command line, or "" if none. This is a cheap first-line check; the authority
// is the post-start socket inspection in process.assertLoopback.
func bindsNonLoopback(cmd string) string {
	// "::1" is loopback, so don't match a bare "::"; flag the unambiguous
	// all-interfaces spellings only.
	for _, bad := range []string{"0.0.0.0", "[::]"} {
		if strings.Contains(cmd, bad) {
			return bad
		}
	}
	return ""
}
