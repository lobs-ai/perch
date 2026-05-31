package daemon

import (
	"fmt"
	"io"

	"github.com/rafe/perch/internal/api"
	"github.com/rafe/perch/internal/config"
	"github.com/rafe/perch/internal/registry"
)

// supervisorIface is the seam between the control plane and the process
// supervisor (internal/supervisor, wired in M2). Keeping it an interface lets
// M0/M1 compile and be tested without a real supervisor.
type supervisorIface interface {
	// Start launches (or, for static apps, registers) the app with the given
	// extra environment (resolved secrets) merged onto the base env contract,
	// returning the assigned loopback port and pid (pid 0 for static).
	Start(app api.App, env map[string]string) (port, pid int, err error)
	Stop(name string) error
	Restart(app api.App, env map[string]string) (port, pid int, err error)
	// Logs returns a reader over the app's captured output; follow streams.
	Logs(name string, follow bool) (io.ReadCloser, error)
}

// secretsIface is the seam to internal/secrets (wired in M4). Resolve returns
// the merged KEY=VALUE map for the given scopes plus the implicit "global";
// List/Set/Delete back the management API. List returns names only.
type secretsIface interface {
	Resolve(scopes []string) (map[string]string, error)
	List() ([]api.SecretRef, error)
	Set(scope, key, value string) error
	Delete(scope, key string) error
}

// startApp resolves secrets, starts the process via the supervisor, and records
// the assigned port/pid/status. Callers must hold c.mu. Static apps need no
// process and go straight to ready; the supervisor drives non-static apps from
// "starting" to "ready"/"unhealthy" asynchronously via its status callback.
func (c *Control) startApp(name string) error {
	app, err := c.reg.Get(name)
	if err != nil {
		return err
	}
	if app.Static {
		return c.reg.SetStatus(name, registry.StatusReady, 0)
	}
	if c.sup == nil {
		return fmt.Errorf("cannot start %q: no supervisor configured", name)
	}
	// The child needs its own URL in the env contract.
	app.URL = config.URLFor(app.Name, app.Reach)

	env := map[string]string{}
	if c.sec != nil {
		resolved, err := c.sec.Resolve(app.Secrets)
		if err != nil {
			return err
		}
		for k, v := range resolved {
			env[k] = v
		}
	}
	port, pid, err := c.sup.Start(app, env)
	if err != nil {
		_ = c.reg.SetStatus(name, registry.StatusCrashed, 0)
		return err
	}
	if port != 0 {
		_ = c.reg.SetPort(name, port)
	}
	return c.reg.SetStatus(name, registry.StatusStarting, pid)
}
