// Package doctor runs idempotent, read-only environment checks for perch and
// reports each as a pass/fail with a suggested fix command. It never mutates
// the system: anything needing sudo or an account action is surfaced as a
// command for the user to run, per the project's bootstrap policy.
package doctor

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/rafe/perch/internal/api"
	"github.com/rafe/perch/internal/config"
)

// Config carries what the checks need to know about this install.
type Config struct {
	PrivateTLD     string
	WildcardCert   string
	WildcardKey    string
	HTTPSPort      int
	CaddyStatus    string // proxy.Server.Status(), reported as-is
	AuthHost        string // OIDC callback host, e.g. auth.perch.dev
	PublicDomain    string // e.g. perch.dev
	OAuthConfigured bool   // the oauth secret scope has the Google credentials
	OIDCLive        bool   // oauth2-proxy is currently supervised
	TunnelConfigured bool  // the cloudflare scope has a connector token
}

// Run executes every check and returns the assembled report.
func Run(cfg Config) api.DoctorReport {
	checks := []api.DoctorCheck{
		checkCaddy(cfg),
		checkMkcert(),
		checkMkcertCA(),
		checkWildcardCert(cfg),
		checkDnsmasq(),
		checkResolver(cfg),
		checkDnsmasqAddress(cfg),
		checkPrivilegedPorts(cfg),
		checkOAuthProxy(),
		checkOAuthClient(cfg),
		checkCloudflared(),
		checkTunnel(cfg),
		checkAgeKey(),
	}
	return api.DoctorReport{Checks: checks}
}

func checkAgeKey() api.DoctorCheck {
	p := config.AgeKeyPath()
	info, err := os.Stat(p)
	if err != nil {
		return api.DoctorCheck{Name: "age-key", OK: true,
			Detail: "secrets keystore not initialised yet (created on first secret)"}
	}
	if info.Mode().Perm() != 0o600 {
		return api.DoctorCheck{Name: "age-key", OK: false,
			Detail: "age key has loose permissions", Fix: "chmod 600 " + p}
	}
	return api.DoctorCheck{Name: "age-key", OK: true, Detail: "secrets key present (600)"}
}

func checkCaddy(cfg Config) api.DoctorCheck {
	ok := cfg.CaddyStatus == "ok"
	detail := "embedded Caddy: " + cfg.CaddyStatus
	c := api.DoctorCheck{Name: "caddy", OK: ok, Detail: detail}
	if !ok {
		c.Fix = "check perchd logs (~/.perch/perchd.log)"
	}
	return c
}

func checkMkcert() api.DoctorCheck {
	if _, err := exec.LookPath("mkcert"); err != nil {
		return api.DoctorCheck{
			Name: "mkcert", OK: false,
			Detail: "mkcert not found (needed for locally-trusted certs)",
			Fix:    "brew install mkcert nss",
		}
	}
	return api.DoctorCheck{Name: "mkcert", OK: true, Detail: "mkcert installed"}
}

func checkMkcertCA() api.DoctorCheck {
	root := mkcertCAROOT()
	if root == "" {
		return api.DoctorCheck{Name: "mkcert-ca", OK: false,
			Detail: "mkcert CA root not found", Fix: "mkcert -install"}
	}
	if _, err := os.Stat(filepath.Join(root, "rootCA.pem")); err != nil {
		return api.DoctorCheck{Name: "mkcert-ca", OK: false,
			Detail: "mkcert local CA not installed into the trust store",
			Fix:    "mkcert -install  # writes the CA to the system trust store (sudo)"}
	}
	return api.DoctorCheck{Name: "mkcert-ca", OK: true, Detail: "local CA installed (" + root + ")"}
}

func checkWildcardCert(cfg Config) api.DoctorCheck {
	wild := "*." + cfg.PrivateTLD
	fix := fmt.Sprintf("mkcert -cert-file %s -key-file %s %q %s",
		cfg.WildcardCert, cfg.WildcardKey, wild, cfg.PrivateTLD)

	if cfg.WildcardCert == "" {
		return api.DoctorCheck{Name: "wildcard-cert", OK: false,
			Detail: "no wildcard cert path configured", Fix: fix}
	}
	leaf, err := loadLeaf(cfg.WildcardCert)
	if err != nil {
		return api.DoctorCheck{Name: "wildcard-cert", OK: false,
			Detail: fmt.Sprintf("%s missing or unreadable", cfg.WildcardCert), Fix: fix}
	}
	if time.Now().After(leaf.NotAfter) {
		return api.DoctorCheck{Name: "wildcard-cert", OK: false,
			Detail: "wildcard cert expired " + leaf.NotAfter.Format("2006-01-02"), Fix: fix}
	}
	if !covers(leaf, wild) {
		return api.DoctorCheck{Name: "wildcard-cert", OK: false,
			Detail: "cert does not cover " + wild, Fix: fix}
	}
	return api.DoctorCheck{Name: "wildcard-cert", OK: true,
		Detail: fmt.Sprintf("%s valid until %s", wild, leaf.NotAfter.Format("2006-01-02"))}
}

func checkDnsmasq() api.DoctorCheck {
	if _, err := exec.LookPath("dnsmasq"); err != nil {
		return api.DoctorCheck{Name: "dnsmasq", OK: false,
			Detail: "dnsmasq not found (resolves the private TLD to loopback)",
			Fix:    "brew install dnsmasq"}
	}
	return api.DoctorCheck{Name: "dnsmasq", OK: true, Detail: "dnsmasq installed"}
}

func checkResolver(cfg Config) api.DoctorCheck {
	path := "/etc/resolver/" + cfg.PrivateTLD
	fix := fmt.Sprintf("sudo mkdir -p /etc/resolver && echo 'nameserver 127.0.0.1' | sudo tee %s", path)
	b, err := os.ReadFile(path)
	if err != nil {
		return api.DoctorCheck{Name: "resolver", OK: false,
			Detail: path + " missing (queries for *." + cfg.PrivateTLD + " won't hit dnsmasq)", Fix: fix}
	}
	if !strings.Contains(string(b), "127.0.0.1") {
		return api.DoctorCheck{Name: "resolver", OK: false,
			Detail: path + " does not point at 127.0.0.1", Fix: fix}
	}
	return api.DoctorCheck{Name: "resolver", OK: true, Detail: path + " → 127.0.0.1"}
}

func checkDnsmasqAddress(cfg Config) api.DoctorCheck {
	want := "address=/" + cfg.PrivateTLD + "/127.0.0.1"
	for _, conf := range dnsmasqConfPaths() {
		if b, err := os.ReadFile(conf); err == nil && strings.Contains(string(b), want) {
			return api.DoctorCheck{Name: "dnsmasq-config", OK: true, Detail: want + " in " + conf}
		}
	}
	conf := primaryDnsmasqConf()
	return api.DoctorCheck{Name: "dnsmasq-config", OK: false,
		Detail: "no " + want + " mapping found",
		Fix:    fmt.Sprintf("echo '%s' >> %s && sudo brew services restart dnsmasq", want, conf)}
}

func checkPrivilegedPorts(cfg Config) api.DoctorCheck {
	if cfg.HTTPSPort >= 1024 {
		return api.DoctorCheck{Name: "ports", OK: true,
			Detail: fmt.Sprintf("HTTPS on high port %d (no privilege needed)", cfg.HTTPSPort)}
	}
	if os.Geteuid() == 0 {
		return api.DoctorCheck{Name: "ports", OK: true,
			Detail: fmt.Sprintf("running as root; can bind :%d", cfg.HTTPSPort)}
	}
	return api.DoctorCheck{Name: "ports", OK: false,
		Detail: fmt.Sprintf("binding :%d needs privilege; perchd is not root", cfg.HTTPSPort),
		Fix:    "run perchd via sudo, or set PERCH_HTTP_PORT/PERCH_HTTPS_PORT to high ports for dev"}
}

func checkOAuthProxy() api.DoctorCheck {
	if _, err := exec.LookPath("oauth2-proxy"); err != nil {
		return api.DoctorCheck{Name: "oauth2-proxy", OK: false,
			Detail: "oauth2-proxy not installed (needed for tailnet/public OIDC)",
			Fix:    "brew install oauth2-proxy"}
	}
	return api.DoctorCheck{Name: "oauth2-proxy", OK: true, Detail: "oauth2-proxy installed"}
}

func checkOAuthClient(cfg Config) api.DoctorCheck {
	if cfg.OAuthConfigured {
		detail := "oauth scope configured"
		if cfg.OIDCLive {
			detail += "; oauth2-proxy live"
		}
		return api.DoctorCheck{Name: "oauth-client", OK: true, Detail: detail}
	}
	host := cfg.AuthHost
	if host == "" {
		host = "auth.perch.dev"
	}
	return api.DoctorCheck{Name: "oauth-client", OK: false,
		Detail: "Google OIDC not configured (private+me works without it; tailnet/public need it)",
		Fix: "create ONE Google OAuth client (Authorized redirect URI https://" + host +
			"/oauth2/callback), then store it: perch secrets set CLIENT_ID=… --scope oauth " +
			"(also CLIENT_SECRET and COOKIE_SECRET=$(openssl rand -base64 32))"}
}

func checkCloudflared() api.DoctorCheck {
	if _, err := exec.LookPath("cloudflared"); err != nil {
		return api.DoctorCheck{Name: "cloudflared", OK: false,
			Detail: "cloudflared not installed (needed for public reach)",
			Fix:    "brew install cloudflared"}
	}
	return api.DoctorCheck{Name: "cloudflared", OK: true, Detail: "cloudflared installed"}
}

func checkTunnel(cfg Config) api.DoctorCheck {
	if cfg.TunnelConfigured {
		return api.DoctorCheck{Name: "cf-tunnel", OK: true, Detail: "cloudflare tunnel token configured"}
	}
	domain := cfg.PublicDomain
	if domain == "" {
		domain = "perch.dev"
	}
	return api.DoctorCheck{Name: "cf-tunnel", OK: false,
		Detail: "public reach not configured (private/tailnet unaffected)",
		Fix: "create a Cloudflare named tunnel for *." + domain + " → https://localhost (noTLSVerify), then: " +
			"perch secrets set TUNNEL_TOKEN=… --scope cloudflare"}
}

// --- helpers ---------------------------------------------------------------

func mkcertCAROOT() string {
	out, err := exec.Command("mkcert", "-CAROOT").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func loadLeaf(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func covers(leaf *x509.Certificate, name string) bool {
	for _, n := range leaf.DNSNames {
		if n == name {
			return true
		}
	}
	return false
}

func dnsmasqConfPaths() []string {
	var paths []string
	for _, base := range []string{"/opt/homebrew/etc", "/usr/local/etc"} {
		paths = append(paths, filepath.Join(base, "dnsmasq.conf"))
		if entries, err := os.ReadDir(filepath.Join(base, "dnsmasq.d")); err == nil {
			for _, e := range entries {
				paths = append(paths, filepath.Join(base, "dnsmasq.d", e.Name()))
			}
		}
	}
	return paths
}

func primaryDnsmasqConf() string {
	for _, base := range []string{"/opt/homebrew/etc", "/usr/local/etc"} {
		if _, err := os.Stat(base); err == nil {
			return filepath.Join(base, "dnsmasq.conf")
		}
	}
	return "/opt/homebrew/etc/dnsmasq.conf"
}
