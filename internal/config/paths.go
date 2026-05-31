// Package config holds filesystem paths and well-known constants shared by
// the perch CLI and the perchd daemon. Everything lives under $PERCH_HOME
// (default ~/.perch) so a single env var can relocate state in tests.
package config

import (
	"fmt"
	"os"
	"path/filepath"
)

// Well-known names. The private TLD was deliberately chosen as .test (not
// .local, which collides with mDNS) per the design decisions.
const (
	PrivateTLD   = "perch.test" // *.perch.test  → loopback (dnsmasq + mkcert)
	TailnetTLD   = "ts.net"     // *.<tailnet>.ts.net (MagicDNS)
	PublicDomain = "perch.dev"  // *.perch.dev   → Cloudflare tunnel
	AuthHost     = "auth.perch.dev"
)

// Home returns $PERCH_HOME or ~/.perch.
func Home() string {
	if v := os.Getenv("PERCH_HOME"); v != "" {
		return v
	}
	h, err := os.UserHomeDir()
	if err != nil {
		// Extremely unusual; fall back to a temp-ish location rather than panic.
		return filepath.Join(os.TempDir(), "perch")
	}
	return filepath.Join(h, ".perch")
}

func Socket() string     { return filepath.Join(Home(), "perchd.sock") }
func PidFile() string    { return filepath.Join(Home(), "perchd.pid") }
func LogFile() string    { return filepath.Join(Home(), "perchd.log") }
func DBPath() string     { return filepath.Join(Home(), "registry.db") }
func LogDir() string     { return filepath.Join(Home(), "logs") }
func SecretsDir() string { return filepath.Join(Home(), "secrets") }
func CaddyData() string  { return filepath.Join(Home(), "caddy") }
func AgeKeyPath() string { return filepath.Join(Home(), "age.key") }
func CertDir() string    { return filepath.Join(Home(), "certs") }
func BinDir() string     { return filepath.Join(Home(), "bin") }

// WildcardCertPath / WildcardKeyPath are where the mkcert-issued *.perch.test
// wildcard is written (by `perch doctor`) and read by the proxy compiler.
func WildcardCertPath() string { return filepath.Join(CertDir(), "wildcard.pem") }
func WildcardKeyPath() string  { return filepath.Join(CertDir(), "wildcard-key.pem") }

// AppLog returns the on-disk log path for an app's captured output.
func AppLog(app string) string { return filepath.Join(LogDir(), app+".log") }

// AccessLogPath is the JSON access log Caddy writes and the metrics tailer reads.
func AccessLogPath() string { return filepath.Join(LogDir(), "access.log") }

// EnsureDirs creates the directory tree perchd needs, with private perms
// (0700) because secrets and the age key live underneath.
func EnsureDirs() error {
	for _, d := range []string{Home(), LogDir(), SecretsDir(), CaddyData(), CertDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("mkdir %s: %w", d, err)
		}
	}
	return nil
}
