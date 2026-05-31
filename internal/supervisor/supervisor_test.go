package supervisor

import (
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rafe/perch/internal/api"
	"github.com/rafe/perch/internal/registry"
)

// TestHelperProcess is not a real test. When PERCH_HELPER=listen it binds the
// loopback PORT and accepts connections until killed, standing in for a
// supervised app. The supervisor under test launches this same test binary.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("PERCH_HELPER") != "listen" {
		return
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+os.Getenv("PORT"))
	if err != nil {
		os.Stderr.WriteString("helper bind failed: " + err.Error() + "\n")
		os.Exit(1)
	}
	os.Stdout.WriteString("helper up on " + os.Getenv("PORT") + "\n")
	// Deliberately echo an injected secret so the scrubber test can assert it is
	// redacted from captured output.
	if tok := os.Getenv("SECRET_TOKEN"); tok != "" {
		os.Stdout.WriteString("leaking secret=" + tok + "\n")
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.Close()
	}
}

// helperRun returns a shell command that re-execs the test binary as the
// listener helper. `exec` keeps the pid we track equal to the listener.
func helperRun() string {
	return "exec '" + os.Args[0] + "' -test.run='^TestHelperProcess$'"
}

func waitStatus(t *testing.T, ch <-chan string, want string, d time.Duration) {
	t.Helper()
	deadline := time.After(d)
	for {
		select {
		case s := <-ch:
			if s == want {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for status %q", want)
		}
	}
}

func TestSupervisorLifecycle(t *testing.T) {
	t.Setenv("PERCH_HOME", t.TempDir())

	statuses := make(chan string, 32)
	sup := New(Options{OnStatus: func(_, status string, _ int) { statuses <- status }})

	app := api.App{
		Name: "demo", Dir: t.TempDir(), Run: helperRun(),
		Reach: "private", Access: "me",
	}
	port, pid, err := sup.Start(app, map[string]string{"PERCH_HELPER": "listen"})
	if err != nil {
		t.Fatal(err)
	}
	if port == 0 || pid == 0 {
		t.Fatalf("expected port and pid, got %d/%d", port, pid)
	}

	waitStatus(t, statuses, registry.StatusReady, 15*time.Second)

	// Port is open and reachable on loopback.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		t.Fatalf("ready app not reachable: %v", err)
	}
	conn.Close()

	// Captured output is retrievable.
	rc, err := sup.Logs("demo", false)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(rc)
	rc.Close()
	if !strings.Contains(string(out), "helper up") {
		t.Fatalf("logs missing helper output: %q", out)
	}

	// Stop terminates the process; the port closes shortly after.
	if err := sup.Stop("demo"); err != nil {
		t.Fatal(err)
	}
	closed := false
	for i := 0; i < 50; i++ {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 200*time.Millisecond)
		if err != nil {
			closed = true
			break
		}
		c.Close()
		time.Sleep(100 * time.Millisecond)
	}
	if !closed {
		t.Fatal("port still open after Stop")
	}
}

// Injected secret values must be redacted from captured logs (invariant #5).
func TestSupervisorScrubsSecrets(t *testing.T) {
	t.Setenv("PERCH_HOME", t.TempDir())
	sup := New(Options{OnStatus: func(string, string, int) {}})
	app := api.App{Name: "leaky", Dir: t.TempDir(), Run: helperRun()}
	const secret = "sk-supersecretvalue-9f3a"
	if _, _, err := sup.Start(app, map[string]string{
		"PERCH_HELPER": "listen",
		"SECRET_TOKEN": secret,
	}); err != nil {
		t.Fatal(err)
	}
	// Give the helper a moment to write its (redacted) line.
	deadline := time.Now().Add(5 * time.Second)
	var out string
	for time.Now().Before(deadline) {
		rc, err := sup.Logs("leaky", false)
		if err == nil {
			b, _ := io.ReadAll(rc)
			rc.Close()
			out = string(b)
			if strings.Contains(out, "secret=") {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = sup.Stop("leaky")
	if strings.Contains(out, secret) {
		t.Fatalf("secret leaked into logs:\n%s", out)
	}
	if !strings.Contains(out, "secret=***") {
		t.Fatalf("expected redacted marker, got:\n%s", out)
	}
}

// A command that explicitly binds a non-loopback address is rejected before any
// process starts (invariant #1).
func TestSupervisorRejectsNonLoopback(t *testing.T) {
	t.Setenv("PERCH_HOME", t.TempDir())
	sup := New(Options{})
	app := api.App{Name: "bad", Dir: t.TempDir(), Run: "python -m http.server $PORT --bind 0.0.0.0"}
	if _, _, err := sup.Start(app, nil); err == nil {
		t.Fatal("expected start to be refused for 0.0.0.0 bind")
	}
}

// Static apps have no process; the supervisor returns a no-op result.
func TestSupervisorStaticNoProcess(t *testing.T) {
	t.Setenv("PERCH_HOME", t.TempDir())
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/index.html", []byte("<h1>hi</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	sup := New(Options{})
	port, pid, err := sup.Start(api.App{Name: "site", Dir: dir}, nil)
	if err != nil || port != 0 || pid != 0 {
		t.Fatalf("static start = (%d,%d,%v), want (0,0,nil)", port, pid, err)
	}
}
