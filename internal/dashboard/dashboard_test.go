package dashboard

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rafe/perch/internal/api"
	"github.com/rafe/perch/internal/metrics"
)

// fakeServer is an in-memory Server for exercising the HTTP surface.
type fakeServer struct {
	apps    map[string]api.App
	secrets map[string]string // "scope/key" -> value (value never read back out)
	tokens  map[string][]api.Token
	actions []string
}

func newFake() *fakeServer {
	return &fakeServer{
		apps:    map[string]api.App{"demo": {Name: "demo", Reach: "private", Access: "me", Status: "ready", URL: "https://demo.perch.test"}},
		secrets: map[string]string{},
		tokens:  map[string][]api.Token{},
	}
}

func (f *fakeServer) List() ([]api.App, error) {
	out := make([]api.App, 0, len(f.apps))
	for _, a := range f.apps {
		out = append(out, a)
	}
	return out, nil
}
func (f *fakeServer) Get(name string) (api.App, error) { return f.apps[name], nil }
func (f *fakeServer) Register(req api.UpRequest) (api.App, error) {
	name := req.Name
	if name == "" {
		name = "registered"
	}
	a := api.App{Name: name, Reach: "private", Access: "me", Status: "ready", URL: "https://" + name + ".perch.test"}
	f.apps[name] = a
	return a, nil
}
func (f *fakeServer) PatchPolicy(name string, p api.PolicyPatch) (api.App, error) {
	a := f.apps[name]
	if p.Reach != nil {
		a.Reach = *p.Reach
	}
	if p.Access != nil {
		a.Access = *p.Access
	}
	if p.Allow != nil {
		a.Allow = p.Allow
	}
	f.apps[name] = a
	return a, nil
}
func (f *fakeServer) Action(name, action string) (api.App, error) {
	f.actions = append(f.actions, name+":"+action)
	return f.apps[name], nil
}
func (f *fakeServer) Remove(name string) error { delete(f.apps, name); return nil }
func (f *fakeServer) Logs(name string, follow bool) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader("hello from " + name)), nil
}
func (f *fakeServer) Doctor() api.DoctorReport {
	return api.DoctorReport{Checks: []api.DoctorCheck{
		{Name: "caddy", OK: true, Detail: "ok"},
		{Name: "wildcard-cert", OK: false, Detail: "missing", Fix: "mkcert ..."},
	}}
}
func (f *fakeServer) ProxyStatus() string { return "ok" }
func (f *fakeServer) SecretsList() ([]api.SecretRef, error) {
	out := []api.SecretRef{}
	for k := range f.secrets {
		scope, key, _ := strings.Cut(k, "/")
		out = append(out, api.SecretRef{Scope: scope, Key: key})
	}
	return out, nil
}
func (f *fakeServer) SecretSet(scope, key, value string) error {
	f.secrets[scope+"/"+key] = value
	return nil
}
func (f *fakeServer) SecretDelete(scope, key string) error {
	delete(f.secrets, scope+"/"+key)
	return nil
}
func (f *fakeServer) IssueToken(app, label string) (api.Token, error) {
	t := api.Token{ID: "tok1", App: app, Label: label, Secret: "plaintext-once", CreatedAt: time.Now()}
	f.tokens[app] = append(f.tokens[app], api.Token{ID: t.ID, App: app, Label: label, CreatedAt: t.CreatedAt})
	return t, nil
}
func (f *fakeServer) ListTokens(app string) ([]api.Token, error) { return f.tokens[app], nil }
func (f *fakeServer) RevokeToken(app, id string) error           { return nil }

func newTestServer() (*httptest.Server, *fakeServer) {
	f := newFake()
	h := Handler(f, metrics.New(), Info{Version: "test", Started: time.Now()})
	return httptest.NewServer(h), f
}

func req(t *testing.T, ts *httptest.Server, method, path string, body any) (*http.Response, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	r, err := http.NewRequest(method, ts.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, out
}

func TestServesHTML(t *testing.T) {
	ts, _ := newTestServer()
	defer ts.Close()
	resp, body := req(t, ts, "GET", "/", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if !bytes.Contains(body, []byte("perch")) || !bytes.Contains(body, []byte("data-tab-panel")) {
		t.Fatalf("home page not rendered")
	}
}

func TestOverview(t *testing.T) {
	ts, _ := newTestServer()
	defer ts.Close()
	_, body := req(t, ts, "GET", "/api/overview", nil)
	var o Overview
	if err := json.Unmarshal(body, &o); err != nil {
		t.Fatal(err)
	}
	if o.Version != "test" || o.Caddy != "ok" {
		t.Fatalf("bad overview: %+v", o)
	}
	if o.Apps != 1 || o.Running != 1 {
		t.Fatalf("counts off: %+v", o)
	}
	if o.Setup.Total != 2 || o.Setup.Passed != 1 || o.Setup.Checks["caddy"] != true {
		t.Fatalf("setup summary off: %+v", o.Setup)
	}
}

func TestActionAndPolicy(t *testing.T) {
	ts, f := newTestServer()
	defer ts.Close()

	if resp, _ := req(t, ts, "POST", "/api/apps/demo/action/restart", nil); resp.StatusCode != 200 {
		t.Fatalf("action status %d", resp.StatusCode)
	}
	if len(f.actions) != 1 || f.actions[0] != "demo:restart" {
		t.Fatalf("action not recorded: %v", f.actions)
	}
	if resp, _ := req(t, ts, "POST", "/api/apps/demo/action/bogus", nil); resp.StatusCode != 400 {
		t.Fatalf("bogus action should be 400, got %d", resp.StatusCode)
	}

	reach := "public"
	req(t, ts, "POST", "/api/apps/demo/policy", api.PolicyPatch{Reach: &reach, Allow: []string{"a@x.com"}})
	if f.apps["demo"].Reach != "public" || len(f.apps["demo"].Allow) != 1 {
		t.Fatalf("policy not applied: %+v", f.apps["demo"])
	}
}

func TestSecretsRoundTrip(t *testing.T) {
	ts, f := newTestServer()
	defer ts.Close()

	if resp, _ := req(t, ts, "PUT", "/api/secrets/oauth/CLIENT_ID", api.SecretSet{Value: "shh"}); resp.StatusCode != 200 {
		t.Fatalf("set status %d", resp.StatusCode)
	}
	if f.secrets["oauth/CLIENT_ID"] != "shh" {
		t.Fatal("secret not stored")
	}
	_, body := req(t, ts, "GET", "/api/secrets", nil)
	if bytes.Contains(body, []byte("shh")) {
		t.Fatal("secret value leaked in list")
	}
	if !bytes.Contains(body, []byte("CLIENT_ID")) {
		t.Fatal("secret name missing from list")
	}
	req(t, ts, "DELETE", "/api/secrets/oauth/CLIENT_ID", nil)
	if _, ok := f.secrets["oauth/CLIENT_ID"]; ok {
		t.Fatal("secret not deleted")
	}
}

func TestTokens(t *testing.T) {
	ts, _ := newTestServer()
	defer ts.Close()
	_, body := req(t, ts, "POST", "/api/apps/demo/tokens", map[string]string{"label": "ci"})
	var tok api.Token
	json.Unmarshal(body, &tok)
	if tok.Secret != "plaintext-once" {
		t.Fatalf("token secret not returned on issue: %s", body)
	}
	_, listBody := req(t, ts, "GET", "/api/apps/demo/tokens", nil)
	if bytes.Contains(listBody, []byte("plaintext-once")) {
		t.Fatal("token secret leaked in list")
	}
}

func TestRegister(t *testing.T) {
	ts, f := newTestServer()
	defer ts.Close()
	resp, _ := req(t, ts, "POST", "/api/apps", api.UpRequest{Dir: "/tmp/x", Name: "fresh"})
	if resp.StatusCode != 200 {
		t.Fatalf("register status %d", resp.StatusCode)
	}
	if _, ok := f.apps["fresh"]; !ok {
		t.Fatal("app not registered")
	}
	// dir is required
	if resp, _ := req(t, ts, "POST", "/api/apps", api.UpRequest{Name: "x"}); resp.StatusCode != 400 {
		t.Fatalf("missing dir should be 400, got %d", resp.StatusCode)
	}
}
