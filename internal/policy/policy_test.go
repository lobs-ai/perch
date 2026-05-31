package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestApplyDefaults(t *testing.T) {
	cases := []struct {
		name       string
		in         Policy
		dir        string
		wantName   string
		wantReach  string
		wantAccess string
	}{
		{"zero -> private+me", Policy{}, "/x/myapp", "myapp", ReachPrivate, AccessMe},
		{"reach public derives me", Policy{Reach: ReachPublic}, "/x/demo", "demo", ReachPublic, AccessMe},
		{"reach tailnet derives tailnet", Policy{Reach: ReachTailnet}, "/x/dev", "dev", ReachTailnet, AccessTailnet},
		{"explicit access wins", Policy{Reach: ReachPublic, Access: AccessOpen}, "/x/o", "o", ReachPublic, AccessOpen},
		{"dir name sanitized", Policy{}, "/x/My_Cool App", "my-cool-app", ReachPrivate, AccessMe},
		{"explicit name kept", Policy{Name: "custom"}, "/x/ignored", "custom", ReachPrivate, AccessMe},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := c.in
			ApplyDefaults(&p, c.dir)
			if p.Name != c.wantName {
				t.Errorf("Name = %q, want %q", p.Name, c.wantName)
			}
			if p.Reach != c.wantReach {
				t.Errorf("Reach = %q, want %q", p.Reach, c.wantReach)
			}
			if p.Access != c.wantAccess {
				t.Errorf("Access = %q, want %q", p.Access, c.wantAccess)
			}
		})
	}
}

func TestDeriveAccessNeverInfersOpen(t *testing.T) {
	for _, reach := range []string{ReachPrivate, ReachTailnet, ReachPublic} {
		if got := DeriveAccess(reach); got == AccessOpen {
			t.Fatalf("DeriveAccess(%q) returned open — open must always be explicit", reach)
		}
	}
}

func TestValidate(t *testing.T) {
	good := Policy{Name: "ok", Reach: ReachPrivate, Access: AccessMe}
	if err := Validate(good); err != nil {
		t.Fatalf("valid policy rejected: %v", err)
	}
	bad := []Policy{
		{Name: "BAD_NAME", Reach: ReachPrivate, Access: AccessMe},
		{Name: "ok", Reach: "everywhere", Access: AccessMe},
		{Name: "ok", Reach: ReachPrivate, Access: "anyone"},
		{Name: "ok", Reach: ReachPrivate, Access: AccessMe, Reauth: "soon"},
		{Name: "-bad", Reach: ReachPrivate, Access: AccessMe},
		{Name: "ok", Reach: ReachPrivate, Access: AccessMe, Port: 70000},
	}
	for i, p := range bad {
		if err := Validate(p); err == nil {
			t.Errorf("case %d: expected validation error for %+v", i, p)
		}
	}
}

func TestSanitizeName(t *testing.T) {
	cases := map[string]string{
		"myapp":         "myapp",
		"My_App":        "my-app",
		"  spaced  ":    "spaced",
		"a..b":          "a-b",
		"weird!@#name":  "weirdname",
		"--lead-trail-": "lead-trail",
	}
	for in, want := range cases {
		if got := SanitizeName(in); got != want {
			t.Errorf("SanitizeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()

	// Missing file: not found, no error.
	if _, found, err := Load(dir); err != nil || found {
		t.Fatalf("missing toml: found=%v err=%v", found, err)
	}

	// Valid file.
	toml := `name = "demo"
reach = "public"
access = "allowlist"
allow = ["amy@example.com"]
secrets = ["openai"]
open_paths = ["/webhooks/*"]
`
	if err := os.WriteFile(filepath.Join(dir, Filename), []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	p, found, err := Load(dir)
	if err != nil || !found {
		t.Fatalf("Load: found=%v err=%v", found, err)
	}
	if p.Name != "demo" || p.Reach != "public" || p.Access != "allowlist" {
		t.Fatalf("parsed wrong: %+v", p)
	}
	if len(p.Allow) != 1 || p.Allow[0] != "amy@example.com" {
		t.Fatalf("allow = %v", p.Allow)
	}

	// Unknown key: error (likely a typo).
	if err := os.WriteFile(filepath.Join(dir, Filename), []byte("naem = \"typo\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(dir); err == nil {
		t.Fatal("expected error on unknown key")
	}
}
