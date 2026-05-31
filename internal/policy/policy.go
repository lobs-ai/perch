// Package policy is the frozen contract between the perch CLI and the perchd
// daemon: the perch.toml schema, its defaults, and the reach→access
// derivation. It is pure (no I/O beyond reading the toml file) so the
// defaulting and validation rules can be unit-tested in isolation.
//
// Any change to this schema must be mirrored in README.md's perch.toml table
// in the same commit (see AGENTS.md).
package policy

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Reach values: how far an app is exposed.
const (
	ReachPrivate = "private" // *.perch.test, loopback only
	ReachTailnet = "tailnet" // *.<tailnet>.ts.net
	ReachPublic  = "public"  // *.perch.dev via Cloudflare tunnel
)

// Access values: who may reach it.
const (
	AccessMe           = "me"            // Google OAuth, email == owner
	AccessAllowlist    = "allowlist"     // Google OAuth, email ∈ allow[]
	AccessTailnet      = "tailnet"       // Tailscale identity, no prompt
	AccessServiceToken = "service-token" // signed bearer token
	AccessOpen         = "open"          // no auth — must be explicit
)

// Policy mirrors perch.toml. Everything is optional; zero values mean "use the
// default", which ApplyDefaults fills in.
type Policy struct {
	Name      string   `toml:"name"`       // subdomain; default = directory name
	Run       string   `toml:"run"`        // start command; default = autodetected
	Port      int      `toml:"port"`       // 0 = perchd assigns a free loopback port
	Reach     string   `toml:"reach"`      // private | tailnet | public (default private)
	Bindings  []string `toml:"bindings"`   // extra reaches served at once (multi-binding)
	Access    string   `toml:"access"`     // me | allowlist | tailnet | service-token | open
	Allow     []string `toml:"allow"`      // emails, when access = allowlist
	Reauth    string   `toml:"reauth"`     // e.g. "5m" — force fresh re-auth
	OpenPaths []string `toml:"open_paths"` // paths exempt from auth
	Secrets   []string `toml:"secrets"`    // secret scopes injected as env at start
}

// Filename is the per-project policy file name.
const Filename = "perch.toml"

// Path returns the perch.toml path for a project directory.
func Path(dir string) string { return filepath.Join(dir, Filename) }

// Load reads dir/perch.toml. The bool reports whether the file existed; a
// missing file is not an error (zero-config is the common case).
func Load(dir string) (p Policy, found bool, err error) {
	path := Path(dir)
	md, err := toml.DecodeFile(path, &p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Policy{}, false, nil
		}
		return Policy{}, false, fmt.Errorf("read %s: %w", path, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		// Unknown keys are a likely typo; surface them rather than ignore.
		keys := make([]string, len(undecoded))
		for i, k := range undecoded {
			keys[i] = k.String()
		}
		return p, true, fmt.Errorf("%s: unknown key(s): %s", path, strings.Join(keys, ", "))
	}
	return p, true, nil
}

// DeriveAccess implements the safe-by-default coupling: an empty access is
// derived from reach. open/open_paths are never inferred.
func DeriveAccess(reach string) string {
	switch reach {
	case ReachTailnet:
		return AccessTailnet
	case ReachPublic:
		return AccessMe // a public URL only *you* can log into, until shared
	default:
		return AccessMe
	}
}

// ApplyDefaults fills unset fields: Name from the directory base, Reach from
// private, and Access derived from Reach. It mutates p in place.
func ApplyDefaults(p *Policy, dir string) {
	if p.Name == "" {
		p.Name = SanitizeName(filepath.Base(dir))
	}
	if p.Reach == "" {
		p.Reach = ReachPrivate
	}
	if p.Access == "" {
		p.Access = DeriveAccess(p.Reach)
	}
}

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// SanitizeName lowercases and replaces invalid characters so a directory like
// "My_App" becomes a valid subdomain label "my-app".
func SanitizeName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_' || r == ' ' || r == '.':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	for strings.Contains(out, "--") {
		out = strings.ReplaceAll(out, "--", "-")
	}
	if len(out) > 63 {
		out = strings.Trim(out[:63], "-")
	}
	return out
}

func validReach(r string) bool {
	switch r {
	case ReachPrivate, ReachTailnet, ReachPublic:
		return true
	}
	return false
}

func validAccess(a string) bool {
	switch a {
	case AccessMe, AccessAllowlist, AccessTailnet, AccessServiceToken, AccessOpen:
		return true
	}
	return false
}

// Validate checks an already-defaulted policy for internal consistency.
func Validate(p Policy) error {
	if !nameRE.MatchString(p.Name) {
		return fmt.Errorf("invalid app name %q: must be a DNS label (lowercase letters, digits, hyphens)", p.Name)
	}
	if !validReach(p.Reach) {
		return fmt.Errorf("invalid reach %q (want private|tailnet|public)", p.Reach)
	}
	for _, b := range p.Bindings {
		if !validReach(b) {
			return fmt.Errorf("invalid binding reach %q (want private|tailnet|public)", b)
		}
	}
	if !validAccess(p.Access) {
		return fmt.Errorf("invalid access %q (want me|allowlist|tailnet|service-token|open)", p.Access)
	}
	if p.Reauth != "" {
		if _, err := time.ParseDuration(p.Reauth); err != nil {
			return fmt.Errorf("invalid reauth %q: %w", p.Reauth, err)
		}
	}
	if p.Port < 0 || p.Port > 65535 {
		return fmt.Errorf("invalid port %d", p.Port)
	}
	return nil
}

// ReauthDuration parses Reauth ("" → 0).
func (p Policy) ReauthDuration() time.Duration {
	if p.Reauth == "" {
		return 0
	}
	d, _ := time.ParseDuration(p.Reauth)
	return d
}
