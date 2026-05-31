package proxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/rafe/perch/internal/api"
)

// testOpts is a deterministic Options for golden assertions.
func testOpts() Options {
	return Options{
		StorageRoot:  "/home/u/.perch/caddy",
		PrivateTLD:   "perch.test",
		WildcardCert: "/home/u/.perch/certs/wildcard.pem",
		WildcardKey:  "/home/u/.perch/certs/wildcard-key.pem",
		HTTPPort:     80,
		HTTPSPort:    443,
	}
}

// decode re-parses the compiled JSON so assertions read structured values
// rather than matching on formatting.
func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("compiled config is not valid JSON: %v", err)
	}
	return m
}

func TestCompileEmpty(t *testing.T) {
	b, err := Compile(nil, testOpts())
	if err != nil {
		t.Fatal(err)
	}
	m := decode(t, b)
	if _, ok := m["apps"]; ok {
		t.Fatalf("expected no apps in empty config, got: %s", b)
	}
	if admin, _ := m["admin"].(map[string]any); admin["disabled"] != true {
		t.Fatal("admin must be disabled")
	}
}

func TestCompileProcessApp(t *testing.T) {
	apps := []api.App{{Name: "blog", Reach: "private", Access: "me", Port: 5051}}
	b, err := Compile(apps, testOpts())
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)

	// Host route, loopback upstream, TLS file loader, redirect server.
	for _, want := range []string{
		`"blog.perch.test"`,
		`"dial": "127.0.0.1:5051"`,
		`"reverse_proxy"`,
		`"load_files"`,
		`/home/u/.perch/certs/wildcard.pem`,
		`"status_code": 308`,
		`"tls_connection_policies"`,
		`"perch-wildcard"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("compiled config missing %q\n%s", want, s)
		}
	}

	// The perch_authz gate must run first (it strips inbound identity at runtime
	// and authenticates) before the upstream sees the request.
	route := firstRoute(t, b)
	handlers := route["handle"].([]any)
	gate := handlers[0].(map[string]any)
	if gate["handler"] != "perch_authz" {
		t.Fatalf("first handler should be perch_authz, got %v", gate["handler"])
	}
	if gate["access"] != "me" || gate["reach"] != "private" {
		t.Fatalf("authz handler missing policy: %+v", gate)
	}
	if route["terminal"] != true {
		t.Fatal("app route must be terminal")
	}
}

func TestCompileAuthzCarriesOwnerAndTokens(t *testing.T) {
	opts := testOpts()
	opts.OwnerEmail = "me@example.com"
	apps := []api.App{{
		Name: "api", Reach: "private", Access: "service-token", Port: 9000,
		TokenHashes: []string{"deadbeef", "cafebabe"},
	}}
	b, _ := Compile(apps, opts)
	s := string(b)
	for _, want := range []string{`"perch_authz"`, `me@example.com`, `"deadbeef"`, `"cafebabe"`} {
		if !strings.Contains(s, want) {
			t.Errorf("authz config missing %q\n%s", want, s)
		}
	}
}

func TestCompileStaticApp(t *testing.T) {
	apps := []api.App{{Name: "site", Reach: "private", Access: "me", Static: true, Dir: "/srv/site"}}
	b, err := Compile(apps, testOpts())
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"file_server"`) || !strings.Contains(s, `/srv/site`) {
		t.Fatalf("static app should use file_server rooted at its dir:\n%s", s)
	}
	if strings.Contains(s, "reverse_proxy") {
		t.Fatal("static app must not reverse_proxy")
	}
}

func TestCompileStoppedProcessApp(t *testing.T) {
	apps := []api.App{{Name: "down", Reach: "private", Access: "me", Port: 0}}
	b, _ := Compile(apps, testOpts())
	s := string(b)
	if !strings.Contains(s, `"status_code": 503`) {
		t.Fatalf("stopped app should serve a 503, got:\n%s", s)
	}
}

func TestCompileSkipsNonPrivate(t *testing.T) {
	apps := []api.App{
		{Name: "pub", Reach: "public", Access: "me", Port: 1},
		{Name: "tn", Reach: "tailnet", Access: "tailnet", Port: 2},
	}
	b, _ := Compile(apps, testOpts())
	m := decode(t, b)
	if _, ok := m["apps"]; ok {
		t.Fatalf("M3 should not route non-private reaches yet:\n%s", b)
	}
}

func TestCompileTailnetRoute(t *testing.T) {
	opts := testOpts()
	opts.TailnetSuffix = "taild4b1e9.ts.net"
	apps := []api.App{{Name: "tn", Reach: "tailnet", Access: "tailnet", Port: 7000}}
	b, _ := Compile(apps, opts)
	s := string(b)
	if !strings.Contains(s, `"tn.taild4b1e9.ts.net"`) {
		t.Fatalf("tailnet app should be host-matched on the real suffix:\n%s", s)
	}
	if !strings.Contains(s, `"reach": "tailnet"`) {
		t.Fatal("authz handler should carry reach=tailnet (whois path)")
	}
}

func TestCompileTailnetSkippedWhenDown(t *testing.T) {
	// No suffix (tailscaled down) → tailnet apps are not routed.
	apps := []api.App{{Name: "tn", Reach: "tailnet", Access: "tailnet", Port: 7000}}
	b, _ := Compile(apps, testOpts()) // testOpts has no TailnetSuffix
	if _, ok := decode(t, b)["apps"]; ok {
		t.Fatalf("tailnet app must not route without a suffix:\n%s", b)
	}
}

func TestCompilePublicRoute(t *testing.T) {
	// PublicDomain is set in testOpts via the default; ensure it's present.
	opts := testOpts()
	opts.PublicDomain = "perch.dev"
	apps := []api.App{{Name: "shop", Reach: "public", Access: "me", Port: 8000}}
	b, _ := Compile(apps, opts)
	s := string(b)
	if !strings.Contains(s, `"shop.perch.dev"`) {
		t.Fatalf("public app should be host-matched on the public domain:\n%s", s)
	}
	// Default access=me with no AuthBase → the authz gate denies (safe behind
	// login). The route still exists; the gate enforces.
	if !strings.Contains(s, `"perch_authz"`) {
		t.Fatal("public route must be authz-gated")
	}
}

func TestCompileDashboardAndAccessLog(t *testing.T) {
	opts := testOpts()
	opts.OwnerEmail = "me@example.com"
	opts.DashboardPort = 7777
	opts.AccessLogPath = "/home/u/.perch/logs/access.log"
	// Even with zero apps, the home route must exist.
	b, _ := Compile(nil, opts)
	s := string(b)
	for _, want := range []string{
		`"home.perch.test"`,            // dashboard host route
		`"dial": "127.0.0.1:7777"`,     // proxied to the in-process dashboard
		`"default_logger_name": "perchaccess"`, // server access log
		`/home/u/.perch/logs/access.log`,       // access log file
		`"perch_authz"`,                // dashboard is gated
	} {
		if !strings.Contains(s, want) {
			t.Errorf("dashboard/access config missing %q\n%s", want, s)
		}
	}
}

func TestCompileLazyRoutesToActivator(t *testing.T) {
	opts := testOpts()
	opts.ActivatorPort = 6000
	apps := []api.App{{Name: "lazy", Reach: "private", Access: "me", Port: 0}} // stopped
	b, _ := Compile(apps, opts)
	s := string(b)
	if !strings.Contains(s, `"dial": "127.0.0.1:6000"`) {
		t.Fatalf("stopped app should route to the activator:\n%s", s)
	}
	if strings.Contains(s, "is stopped. Run") {
		t.Fatal("with an activator there should be no stopped-notice")
	}
}

func TestCompileMultiBinding(t *testing.T) {
	opts := testOpts()
	opts.TailnetSuffix = "taild4b1e9.ts.net"
	apps := []api.App{{
		Name: "app", Reach: "private", Bindings: []string{"private", "tailnet"},
		Access: "me", Port: 9001,
	}}
	b, _ := Compile(apps, opts)
	s := string(b)
	// One route per binding, same upstream.
	if !strings.Contains(s, `"app.perch.test"`) || !strings.Contains(s, `"app.taild4b1e9.ts.net"`) {
		t.Fatalf("expected both private and tailnet hosts:\n%s", s)
	}
	if c := strings.Count(s, `"dial": "127.0.0.1:9001"`); c != 2 {
		t.Fatalf("expected 2 routes to the same upstream, got %d", c)
	}
}

func TestCompileNoCertServesNotice(t *testing.T) {
	opts := testOpts()
	opts.WildcardCert, opts.WildcardKey = "", ""
	apps := []api.App{{Name: "blog", Reach: "private", Port: 5051}}
	b, _ := Compile(apps, opts)
	s := string(b)
	if strings.Contains(s, ":443") {
		t.Fatal("must not bind a certless HTTPS listener")
	}
	if !strings.Contains(s, "perch doctor") {
		t.Fatalf("uncertified box should serve a doctor hint:\n%s", s)
	}
}

// --- helpers ---------------------------------------------------------------

func firstRoute(t *testing.T, b []byte) map[string]any {
	t.Helper()
	m := decode(t, b)
	servers := m["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)
	perch := servers["perch"].(map[string]any)
	routes := perch["routes"].([]any)
	if len(routes) == 0 {
		t.Fatal("no routes compiled")
	}
	return routes[0].(map[string]any)
}

func contains(xs []any, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
