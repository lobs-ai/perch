package cloudflare

import "strings"

import "testing"

func TestArgsTokenRun(t *testing.T) {
	args := strings.Join(Args("tok-123"), " ")
	for _, want := range []string{"tunnel", "run", "--token tok-123", "--no-autoupdate"} {
		if !strings.Contains(args, want) {
			t.Errorf("cloudflared args missing %q\n%s", want, args)
		}
	}
}
