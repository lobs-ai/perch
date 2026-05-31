package supervisor

import (
	"context"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rafe/perch/internal/api"
	"github.com/rafe/perch/internal/detect"
	"github.com/rafe/perch/internal/registry"
)

const (
	maxRestarts    = 5                // give up after this many crash-restarts
	healthTimeout  = 60 * time.Second // mark unhealthy if the port never opens
	healthInterval = 300 * time.Millisecond
	termGrace      = 8 * time.Second // SIGTERM → SIGKILL escalation window
)

// process is one supervised app: its command, allocated port, child handle, and
// supervision state. Methods that touch the child guard it with mu.
type process struct {
	name string
	app  api.App
	spec detect.RunSpec
	port int
	env  map[string]string

	log *slog.Logger
	sup *Supervisor

	mu           sync.Mutex
	cmd          *exec.Cmd
	stopping     bool
	restarts     int
	healthCancel context.CancelFunc

	done chan struct{} // closed when supervise() returns
}

// launch builds and starts the child process in its own process group (so the
// whole tree can be signalled), wiring stdout/stderr to the app log. For Docker
// projects it first builds the image and synthesises the `docker run` command.
func (p *process) launch() error {
	command := p.spec.Command
	if p.spec.Docker {
		cmd, err := p.dockerCommand()
		if err != nil {
			return err
		}
		command = cmd
	}

	lw, err := newScrubbingLogWriter(p.name, p.env)
	if err != nil {
		return err
	}

	c := exec.Command("/bin/sh", "-c", command)
	c.Dir = p.spec.Dir
	c.Env = p.buildEnv()
	c.Stdout = lw
	c.Stderr = lw
	// New process group: kill(-pgid) reaches dev servers that fork children.
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := c.Start(); err != nil {
		lw.Close()
		return err
	}
	p.mu.Lock()
	p.cmd = c
	p.mu.Unlock()
	p.log.Info("app started", "app", p.name, "pid", c.Process.Pid, "port", p.port, "stack", p.spec.Stack)
	return nil
}

// supervise waits on the child and restarts it on crash with capped backoff,
// running a fresh health check per launch. It exits (closing done) when the app
// is stopped or exhausts its restart budget.
func (p *process) supervise() {
	defer close(p.done)
	backoff := time.Second
	for {
		ctx, cancel := context.WithCancel(context.Background())
		p.mu.Lock()
		p.healthCancel = cancel
		cmd := p.cmd
		p.mu.Unlock()

		go p.healthCheck(ctx)
		err := cmd.Wait()
		cancel() // stop this launch's health check

		if p.isStopping() {
			p.sup.onStatus(p.name, registry.StatusStopped, 0)
			return
		}
		p.log.Warn("app exited unexpectedly", "app", p.name, "err", err)
		p.sup.onStatus(p.name, registry.StatusCrashed, 0)

		p.restarts++
		if p.restarts > maxRestarts {
			p.log.Error("app exceeded restart budget; giving up", "app", p.name, "restarts", p.restarts)
			return
		}
		if !p.sleep(backoff) {
			return // stopped during backoff
		}
		backoff = capBackoff(backoff * 2)

		if err := p.launch(); err != nil {
			p.log.Error("relaunch failed", "app", p.name, "err", err)
			p.sup.onStatus(p.name, registry.StatusCrashed, 0)
			return
		}
		p.sup.onStatus(p.name, registry.StatusStarting, p.pid())
	}
}

// healthCheck polls the loopback port until it opens (or times out). On first
// connect it asserts the app is loopback-bound, then marks it ready.
func (p *process) healthCheck(ctx context.Context) {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(p.port))
	deadline := time.Now().Add(healthTimeout)
	for {
		if ctx.Err() != nil {
			return
		}
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			conn.Close()
			if bad := p.assertLoopback(); bad != "" {
				p.log.Error("app bound a non-loopback address; refusing to serve",
					"app", p.name, "addr", bad)
				p.sup.onStatus(p.name, registry.StatusUnhealthy, p.pid())
				go p.sup.Stop(p.name)
				return
			}
			p.log.Info("app ready", "app", p.name, "port", p.port)
			p.sup.onStatus(p.name, registry.StatusReady, p.pid())
			p.resetRestarts()
			return
		}
		if time.Now().After(deadline) {
			p.log.Warn("app did not open its port in time", "app", p.name, "port", p.port)
			p.sup.onStatus(p.name, registry.StatusUnhealthy, p.pid())
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(healthInterval):
		}
	}
}

// assertLoopback inspects the actual listening socket(s) on the app's port and
// returns a non-loopback address if the app bound one. Best-effort: if lsof is
// unavailable or reports nothing, it returns "" (cannot verify, do not block).
func (p *process) assertLoopback() string {
	out, err := exec.Command("lsof", "-nP", "-iTCP:"+strconv.Itoa(p.port), "-sTCP:LISTEN").Output()
	if err != nil {
		return "" // lsof missing or no listeners yet — can't verify
	}
	suffix := ":" + strconv.Itoa(p.port)
	for _, line := range strings.Split(string(out), "\n") {
		for _, tok := range strings.Fields(line) {
			if !strings.HasSuffix(tok, suffix) {
				continue
			}
			host := strings.TrimSuffix(tok, suffix)
			host = strings.TrimPrefix(host, "[")
			host = strings.TrimSuffix(host, "]")
			switch host {
			case "127.0.0.1", "::1", "localhost":
				// loopback — fine
			default:
				return tok // e.g. "*:3000" or "0.0.0.0:3000" or a LAN IP
			}
		}
	}
	return ""
}

// terminate stops the process group (SIGTERM, escalating to SIGKILL) and waits
// for supervise to unwind. Safe to call once per process.
func (p *process) terminate() {
	p.mu.Lock()
	p.stopping = true
	cancel := p.healthCancel
	cmd := p.cmd
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if cmd == nil || cmd.Process == nil {
		<-p.done
		return
	}
	pgid := cmd.Process.Pid
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	if p.spec.Docker {
		// --rm containers stop on the client's SIGTERM, but make sure.
		_ = exec.Command("docker", "stop", "perch-"+p.name).Run()
	}
	select {
	case <-p.done:
	case <-time.After(termGrace):
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-p.done
	}
}

// buildEnv assembles the child environment: the inherited env, the perch
// contract vars, then resolved secrets (which may override).
func (p *process) buildEnv() []string {
	env := os.Environ()
	add := func(k, v string) { env = append(env, k+"="+v) }
	add("PORT", strconv.Itoa(p.port))
	add("HOST", "127.0.0.1") // binding hint for servers that read it
	add("PERCH_APP", p.app.Name)
	add("PERCH_URL", p.app.URL)
	add("PERCH_REACH", p.app.Reach)
	add("PERCH_ACCESS", p.app.Access)
	for k, v := range p.env {
		add(k, v)
	}
	return env
}

func (p *process) pid() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *process) isStopping() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stopping
}

func (p *process) resetRestarts() {
	p.mu.Lock()
	p.restarts = 0
	p.mu.Unlock()
}

// sleep waits for d, returning false if the app is asked to stop meanwhile.
func (p *process) sleep(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	for {
		if p.isStopping() {
			return false
		}
		select {
		case <-t.C:
			return true
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func capBackoff(d time.Duration) time.Duration {
	if d > 30*time.Second {
		return 30 * time.Second
	}
	return d
}

func freeLoopbackPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}
