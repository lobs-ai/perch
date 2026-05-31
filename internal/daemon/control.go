package daemon

import (
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rafe/perch/internal/api"
	"github.com/rafe/perch/internal/config"
	"github.com/rafe/perch/internal/detect"
	"github.com/rafe/perch/internal/policy"
	"github.com/rafe/perch/internal/proxy"
	"github.com/rafe/perch/internal/registry"
	"github.com/rafe/perch/internal/token"
)

// Control is the daemon's orchestration core: it ties the registry, the proxy
// (and, from M2/M4, the supervisor and secrets store) together so a single
// "app changed" event recompiles Caddy and (re)starts processes in order.
// Dependencies grow per milestone.
type Control struct {
	log   *slog.Logger
	reg   *registry.Registry
	proxy *proxy.Server
	opts  proxy.Options

	sup supervisorIface // M2; nil until wired
	sec secretsIface    // M4; nil until wired

	mu sync.Mutex // serialises register/recompile so Caddy reloads are ordered
}

// ControlOptions are the dependencies for NewControl.
type ControlOptions struct {
	Log     *slog.Logger
	Reg     *registry.Registry
	Proxy   *proxy.Server
	Compile proxy.Options
	Sup     supervisorIface // M2; nil disables process management
	Sec     secretsIface    // M4; nil means no secret injection
}

func NewControl(o ControlOptions) *Control {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Control{
		log:   o.Log,
		reg:   o.Reg,
		proxy: o.Proxy,
		opts:  o.Compile,
		sup:   o.Sup,
		sec:   o.Sec,
	}
}

// Register loads the project's perch.toml, applies CLI overrides and defaults,
// validates, persists, and recompiles the proxy. In M1 it does not start the
// app (that is M2's supervisor); the returned app carries status=stopped.
func (c *Control) Register(req api.UpRequest) (api.App, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	dir, err := filepath.Abs(req.Dir)
	if err != nil {
		return api.App{}, fmt.Errorf("resolve dir: %w", err)
	}
	pol, _, err := policy.Load(dir)
	if err != nil {
		return api.App{}, err
	}
	applyOverrides(&pol, req)
	policy.ApplyDefaults(&pol, dir)
	if err := policy.Validate(pol); err != nil {
		return api.App{}, err
	}

	exists, err := c.reg.Exists(pol.Name)
	if err != nil {
		return api.App{}, err
	}
	app := appFromPolicy(pol, dir)
	// Detect statically so the registry records static=1 (M3's compiler picks
	// file_server vs reverse_proxy from it) and a static dir's serve root. A
	// detection error here is non-fatal — the app registers, and starting a
	// non-static app surfaces the same error with a clear message.
	if spec, derr := detect.Detect(dir, pol.Run); derr == nil {
		app.Static = spec.Static
		if spec.Static {
			app.Dir = spec.StaticRoot
		}
	}
	if exists {
		// Preserve runtime fields; only the policy changes.
		if err := c.reg.UpdatePolicy(app); err != nil {
			return api.App{}, err
		}
	} else {
		if err := c.reg.Create(app); err != nil {
			return api.App{}, err
		}
	}

	if err := c.startIfPossible(pol, req); err != nil {
		return api.App{}, err
	}
	if err := c.recompile(); err != nil {
		c.log.Warn("recompile after register failed", "app", pol.Name, "err", err)
	}
	return c.get(pol.Name)
}

// startIfPossible is a no-op in M1 (no supervisor). M2 overrides this to start
// the process and assign a port.
func (c *Control) startIfPossible(pol policy.Policy, req api.UpRequest) error {
	if c.sup == nil || req.NoStart {
		return nil
	}
	return c.startApp(pol.Name)
}

// Remove stops (M2) and deletes an app, then recompiles.
func (c *Control) Remove(name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sup != nil {
		_ = c.sup.Stop(name)
	}
	if err := c.reg.Delete(name); err != nil {
		return err
	}
	if err := c.recompile(); err != nil {
		c.log.Warn("recompile after remove failed", "app", name, "err", err)
	}
	return nil
}

// Action runs a lifecycle verb (up|down|restart) against a registered app and
// returns its refreshed record. Recompiles afterwards so the proxy tracks any
// port change.
func (c *Control) Action(name, action string) (api.App, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.reg.Get(name); err != nil {
		return api.App{}, err
	}
	var err error
	switch action {
	case "up":
		err = c.startApp(name)
	case "down":
		err = c.stopApp(name)
	case "restart":
		if err = c.stopApp(name); err == nil {
			err = c.startApp(name)
		}
	default:
		return api.App{}, fmt.Errorf("unknown action %q", action)
	}
	if err != nil {
		return api.App{}, err
	}
	if rerr := c.recompile(); rerr != nil {
		c.log.Warn("recompile after action failed", "app", name, "action", action, "err", rerr)
	}
	return c.get(name)
}

// stopApp stops an app's process (no-op for static apps) and marks it stopped.
func (c *Control) stopApp(name string) error {
	app, err := c.reg.Get(name)
	if err != nil {
		return err
	}
	if !app.Static && c.sup != nil {
		if err := c.sup.Stop(name); err != nil {
			return err
		}
	}
	return c.reg.SetStatus(name, registry.StatusStopped, 0)
}

// SecretsList returns every (scope, key) pair — names only, never values.
func (c *Control) SecretsList() ([]api.SecretRef, error) {
	if c.sec == nil {
		return nil, fmt.Errorf("secrets store unavailable")
	}
	return c.sec.List()
}

// SecretSet stores a value under scope/key.
func (c *Control) SecretSet(scope, key, value string) error {
	if c.sec == nil {
		return fmt.Errorf("secrets store unavailable")
	}
	return c.sec.Set(scope, key, value)
}

// SecretDelete removes scope/key.
func (c *Control) SecretDelete(scope, key string) error {
	if c.sec == nil {
		return fmt.Errorf("secrets store unavailable")
	}
	return c.sec.Delete(scope, key)
}

// Wake lazily starts an app on first request and returns its loopback port once
// ready. Static apps return port 0 (Caddy serves them directly). Concurrent
// callers that find it already starting just wait. Backs the activator.
func (c *Control) Wake(name string) (int, error) {
	a, err := c.reg.Get(name)
	if err != nil {
		return 0, err
	}
	if a.Static {
		return 0, nil
	}
	if a.Status == registry.StatusReady && a.Port != 0 {
		return a.Port, nil
	}
	if a.Status != registry.StatusStarting {
		if _, err := c.Action(name, "up"); err != nil {
			return 0, err
		}
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		a, err := c.reg.Get(name)
		if err != nil {
			return 0, err
		}
		if a.Status == registry.StatusReady && a.Port != 0 {
			return a.Port, nil
		}
		if a.Status == registry.StatusCrashed {
			return 0, fmt.Errorf("app %q crashed on wake", name)
		}
		time.Sleep(150 * time.Millisecond)
	}
	return 0, fmt.Errorf("app %q did not become ready in time", name)
}

// IdleApps returns ready, non-static apps with no traffic since the cutoff that
// also became ready before the cutoff (so a just-started app isn't reaped before
// its first request). active is the set of hosts seen recently.
func (c *Control) IdleApps(active map[string]bool, cutoff time.Time) []string {
	apps, err := c.reg.List()
	if err != nil {
		return nil
	}
	var idle []string
	for _, a := range apps {
		if a.Static || a.Status != registry.StatusReady {
			continue
		}
		if a.UpdatedAt.After(cutoff) {
			continue // recently (re)started — give it a grace window
		}
		host := c.hostOf(a.Name, a.Reach)
		if !active[host] {
			idle = append(idle, a.Name)
		}
	}
	return idle
}

// Stop stops an app's process and marks it stopped (recompiling so its route
// falls back to the activator). Exposed for the idle reaper.
func (c *Control) Stop(name string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.stopApp(name); err != nil {
		return err
	}
	if err := c.recompile(); err != nil {
		c.log.Warn("recompile after idle stop failed", "app", name, "err", err)
	}
	return nil
}

// Logs returns a reader over an app's captured output. Static apps have none.
func (c *Control) Logs(name string, follow bool) (io.ReadCloser, error) {
	app, err := c.reg.Get(name)
	if err != nil {
		return nil, err
	}
	if app.Static {
		return nil, fmt.Errorf("%q is a static site; it has no process logs", name)
	}
	if c.sup == nil {
		return nil, fmt.Errorf("supervisor unavailable")
	}
	return c.sup.Logs(name, follow)
}

func (c *Control) List() ([]api.App, error) {
	apps, err := c.reg.List()
	if err != nil {
		return nil, err
	}
	for i := range apps {
		apps[i].URL = c.urlFor(apps[i].Name, apps[i].Reach)
	}
	return apps, nil
}

// urlFor builds an app's primary URL, using the live tailnet suffix for tailnet
// reach (config.URLFor only knows the generic ts.net placeholder). In dev mode
// the local Caddy listens on a non-standard HTTPS port and serves private/tailnet
// reach directly, so those URLs carry the port; public arrives via the
// Cloudflare edge on 443, so it never does.
func (c *Control) urlFor(name, reach string) string {
	u := config.URLFor(name, reach)
	if reach == "tailnet" && c.opts.TailnetSuffix != "" {
		u = "https://" + name + "." + c.opts.TailnetSuffix
	}
	if reach != "public" && c.opts.HTTPSPort != 0 && c.opts.HTTPSPort != 443 {
		u += ":" + strconv.Itoa(c.opts.HTTPSPort)
	}
	return u
}

// hostOf returns an app's request host without scheme or port, for matching
// against the metrics aggregator's port-stripped host keys.
func (c *Control) hostOf(name, reach string) string {
	host := strings.TrimPrefix(c.urlFor(name, reach), "https://")
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return host
}

// PatchPolicy applies a policy change (reach/access/allow/reauth) to an app,
// re-validates, persists, and recompiles. Backs publish/share/private.
func (c *Control) PatchPolicy(name string, p api.PolicyPatch) (api.App, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	app, err := c.reg.Get(name)
	if err != nil {
		return api.App{}, err
	}
	if p.Reach != nil {
		app.Reach = *p.Reach
	}
	if p.Bindings != nil {
		app.Bindings = p.Bindings
		if len(app.Bindings) > 0 {
			app.Reach = app.Bindings[0] // primary = first binding
		}
	}
	if p.Access != nil {
		app.Access = *p.Access
	}
	if p.Reauth != nil {
		app.Reauth = *p.Reauth
	}
	if p.Allow != nil {
		app.Allow = p.Allow
	}
	for _, e := range p.AddAllow {
		if !contains(app.Allow, e) {
			app.Allow = append(app.Allow, e)
		}
	}
	if len(p.DelAllow) > 0 {
		app.Allow = without(app.Allow, p.DelAllow)
	}
	// An emptied access re-derives from the (possibly new) reach; open is never
	// inferred (policy.DeriveAccess enforces that).
	if app.Access == "" {
		app.Access = policy.DeriveAccess(app.Reach)
	}
	pol := policy.Policy{
		Name: app.Name, Reach: app.Reach, Bindings: app.Bindings, Access: app.Access,
		Allow: app.Allow, Reauth: app.Reauth,
	}
	if err := policy.Validate(pol); err != nil {
		return api.App{}, err
	}
	if err := c.reg.UpdatePolicy(app); err != nil {
		return api.App{}, err
	}
	if err := c.recompile(); err != nil {
		c.log.Warn("recompile after policy patch failed", "app", name, "err", err)
	}
	return c.get(name)
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

func without(xs, drop []string) []string {
	var out []string
	for _, x := range xs {
		if !contains(drop, x) {
			out = append(out, x)
		}
	}
	return out
}

func (c *Control) Get(name string) (api.App, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.get(name)
}

// get is the unlocked variant for internal callers already holding mu.
func (c *Control) get(name string) (api.App, error) {
	a, err := c.reg.Get(name)
	if err != nil {
		return api.App{}, err
	}
	a.URL = c.urlFor(a.Name, a.Reach)
	return a, nil
}

func (c *Control) counts() (total, running int) {
	apps, err := c.reg.List()
	if err != nil {
		return 0, 0
	}
	for _, a := range apps {
		if a.Status == registry.StatusReady {
			running++
		}
	}
	return len(apps), running
}

// recompile rebuilds the Caddy config from the current registry and applies it.
// Safe (and cheap) to call on every change — including token issue/revoke, so
// the authz gate's embedded hashes stay current.
func (c *Control) recompile() error {
	if c.proxy == nil {
		return nil
	}
	apps, err := c.appsForCompile()
	if err != nil {
		return err
	}
	cfg, err := proxy.Compile(apps, c.opts)
	if err != nil {
		return err
	}
	return c.proxy.Apply(cfg)
}

// appsForCompile lists apps with their URL and live (non-revoked) token hashes
// attached, ready for the proxy compiler. Token hashes are in-process only.
func (c *Control) appsForCompile() ([]api.App, error) {
	apps, err := c.reg.List()
	if err != nil {
		return nil, err
	}
	for i := range apps {
		apps[i].URL = c.urlFor(apps[i].Name, apps[i].Reach)
		toks, err := c.reg.ListTokens(apps[i].Name)
		if err != nil {
			return nil, err
		}
		var hashes []string
		for _, t := range toks {
			if !t.Revoked {
				hashes = append(hashes, t.Hash)
			}
		}
		apps[i].TokenHashes = hashes
	}
	return apps, nil
}

// IssueToken mints a service token for app, stores only its hash, recompiles so
// the authz gate accepts it, and returns the plaintext secret once.
func (c *Control) IssueToken(app, label string) (api.Token, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.reg.Get(app); err != nil {
		return api.Token{}, err
	}
	secret, hash, err := token.New()
	if err != nil {
		return api.Token{}, err
	}
	id, err := token.ID()
	if err != nil {
		return api.Token{}, err
	}
	row := registry.Token{ID: id, App: app, Hash: hash, Label: label, CreatedAt: time.Now().UTC()}
	if err := c.reg.CreateToken(row); err != nil {
		return api.Token{}, err
	}
	if err := c.recompile(); err != nil {
		c.log.Warn("recompile after token issue failed", "app", app, "err", err)
	}
	return api.Token{ID: id, App: app, Label: label, Secret: secret, CreatedAt: row.CreatedAt}, nil
}

// ListTokens returns an app's tokens without secrets or hashes.
func (c *Control) ListTokens(app string) ([]api.Token, error) {
	if _, err := c.reg.Get(app); err != nil {
		return nil, err
	}
	toks, err := c.reg.ListTokens(app)
	if err != nil {
		return nil, err
	}
	out := make([]api.Token, 0, len(toks))
	for _, t := range toks {
		out = append(out, api.Token{
			ID: t.ID, App: t.App, Label: t.Label,
			CreatedAt: t.CreatedAt, LastUsedAt: t.LastUsedAt, Revoked: t.Revoked,
		})
	}
	return out, nil
}

// RevokeToken revokes a token and recompiles so the gate rejects it.
func (c *Control) RevokeToken(app, id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.reg.RevokeToken(app, id); err != nil {
		return err
	}
	if err := c.recompile(); err != nil {
		c.log.Warn("recompile after token revoke failed", "app", app, "err", err)
	}
	return nil
}

// applyOverrides layers explicit CLI flags on top of the loaded policy.
func applyOverrides(p *policy.Policy, req api.UpRequest) {
	if req.Name != "" {
		p.Name = req.Name
	}
	if req.Reach != "" {
		p.Reach = req.Reach
	}
	if req.Access != "" {
		p.Access = req.Access
	}
	if req.Run != "" {
		p.Run = req.Run
	}
	if req.Port != 0 {
		p.Port = req.Port
	}
}

func appFromPolicy(p policy.Policy, dir string) api.App {
	return api.App{
		Name:      p.Name,
		Dir:       dir,
		Reach:     p.Reach,
		Bindings:  p.Bindings,
		Access:    p.Access,
		Allow:     p.Allow,
		Reauth:    p.Reauth,
		OpenPaths: p.OpenPaths,
		Secrets:   p.Secrets,
		Run:       p.Run,
		Port:      p.Port,
		Status:    registry.StatusStopped,
	}
}
