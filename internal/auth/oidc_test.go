package auth

import (
	"strings"
	"testing"
)

func TestSettingsFromEnvRequiresCredentials(t *testing.T) {
	if _, ok := SettingsFromEnv(map[string]string{"CLIENT_ID": "x"}, ".perch.dev", ""); ok {
		t.Fatal("incomplete oauth scope should not be ok")
	}
	s, ok := SettingsFromEnv(map[string]string{
		KeyClientID: "id", KeyClientSecret: "sec", KeyCookieSecret: "cookie",
	}, ".perch.dev", "https://auth.perch.dev/oauth2/callback")
	if !ok {
		t.Fatal("complete oauth scope should be ok")
	}
	if s.AuthBase() != "http://127.0.0.1:4180" {
		t.Fatalf("unexpected auth base: %s", s.AuthBase())
	}
}

func TestArgsForwardAuthShape(t *testing.T) {
	s, _ := SettingsFromEnv(map[string]string{
		KeyClientID: "id", KeyClientSecret: "sec", KeyCookieSecret: "cookie",
	}, ".perch.dev", "https://auth.perch.dev/oauth2/callback")
	args := strings.Join(s.Args(), " ")
	for _, want := range []string{
		"--provider=google",
		"--upstream=static://202", // forward-auth: 202 when authenticated
		"--set-xauthrequest=true", // expose verified identity headers
		"--reverse-proxy=true",
		"--cookie-domain=.perch.dev",
		"--redirect-url=https://auth.perch.dev/oauth2/callback",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("oauth2-proxy args missing %q\n%s", want, args)
		}
	}
}
