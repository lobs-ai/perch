// Package dashboard is perch's measurement *and* control plane for humans: a
// small in-process web app, served (dogfooded) at home.<private-tld>, that
// reads and drives the same control plane the CLI does. It lists apps with live
// status, streams logs, shows per-app request metrics, flips policy, runs the
// environment doctor, manages secrets and service tokens, and walks first-time
// users through setup — all over a thin JSON API backing an embedded
// single-page app. It holds no state of its own.
package dashboard

import (
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/rafe/perch/internal/api"
	"github.com/rafe/perch/internal/metrics"
)

//go:embed index.html
var indexHTML []byte

// Server is the slice of the daemon's control plane the dashboard drives. It is
// satisfied by *daemon.Control, so the home page can do everything the CLI can
// without a second code path.
type Server interface {
	List() ([]api.App, error)
	Get(name string) (api.App, error)
	Register(req api.UpRequest) (api.App, error)
	PatchPolicy(name string, p api.PolicyPatch) (api.App, error)
	Action(name, action string) (api.App, error)
	Remove(name string) error
	Logs(name string, follow bool) (io.ReadCloser, error)
	Doctor() api.DoctorReport
	ProxyStatus() string
	SecretsList() ([]api.SecretRef, error)
	SecretSet(scope, key, value string) error
	SecretDelete(scope, key string) error
	IssueToken(app, label string) (api.Token, error)
	ListTokens(app string) ([]api.Token, error)
	RevokeToken(app, id string) error
}

// Metrics provides the per-host traffic snapshot.
type Metrics interface {
	Snapshot() map[string]metrics.Stat
}

// Info is the static daemon identity the overview reports (version + when it
// started, for uptime).
type Info struct {
	Version string
	Started time.Time
}

// Overview is the home tab's at-a-glance payload: daemon health, a setup
// readiness summary, and rolled-up traffic. It is composed on each request from
// the control plane; the dashboard stores nothing.
type Overview struct {
	Version string         `json:"version"`
	Uptime  string         `json:"uptime"`
	Caddy   string         `json:"caddy"`
	Apps    int            `json:"apps"`
	Running int            `json:"running"`
	Setup   SetupSummary   `json:"setup"`
	Traffic TrafficSummary `json:"traffic"`
}

// SetupSummary distills the doctor report: how many checks pass and a per-check
// ok map so the UI can light up each reach without a second round-trip.
type SetupSummary struct {
	Passed int             `json:"passed"`
	Total  int             `json:"total"`
	Checks map[string]bool `json:"checks"`
}

// TrafficSummary rolls every host's counters into one line.
type TrafficSummary struct {
	Requests    int64 `json:"requests"`
	Status2xx   int64 `json:"status_2xx"`
	Status4xx   int64 `json:"status_4xx"`
	Status5xx   int64 `json:"status_5xx"`
	ActiveHosts int   `json:"active_hosts"`
}

// Handler builds the dashboard HTTP handler. srv drives the control plane, m
// supplies traffic, info names the running daemon.
func Handler(srv Server, m Metrics, info Info) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/html; charset=utf-8")
		w.Write(indexHTML)
	})

	mux.HandleFunc("GET /api/overview", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, buildOverview(srv, m, info))
	})

	mux.HandleFunc("GET /api/apps", func(w http.ResponseWriter, r *http.Request) {
		apps, err := srv.List()
		if err != nil {
			httpError(w, err)
			return
		}
		if apps == nil {
			apps = []api.App{}
		}
		writeJSON(w, apps)
	})

	mux.HandleFunc("GET /api/metrics", func(w http.ResponseWriter, r *http.Request) {
		if m == nil {
			writeJSON(w, map[string]metrics.Stat{})
			return
		}
		writeJSON(w, m.Snapshot())
	})

	// Bring a project folder online (register + start), the dashboard twin of
	// `perch up`. Dir is interpreted on the daemon host — same machine as the
	// owner viewing this page.
	mux.HandleFunc("POST /api/apps", func(w http.ResponseWriter, r *http.Request) {
		var req api.UpRequest
		if err := decode(r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Dir == "" {
			http.Error(w, "dir is required", http.StatusBadRequest)
			return
		}
		app, err := srv.Register(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, app)
	})

	mux.HandleFunc("GET /api/doctor", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, srv.Doctor())
	})

	mux.HandleFunc("POST /api/apps/{name}/policy", func(w http.ResponseWriter, r *http.Request) {
		var p api.PolicyPatch
		if err := decode(r, &p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		app, err := srv.PatchPolicy(r.PathValue("name"), p)
		if err != nil {
			httpError(w, err)
			return
		}
		writeJSON(w, app)
	})

	// Lifecycle action: up | down | restart.
	mux.HandleFunc("POST /api/apps/{name}/action/{action}", func(w http.ResponseWriter, r *http.Request) {
		action := r.PathValue("action")
		switch action {
		case "up", "down", "restart":
		default:
			http.Error(w, "unknown action: "+action, http.StatusBadRequest)
			return
		}
		app, err := srv.Action(r.PathValue("name"), action)
		if err != nil {
			httpError(w, err)
			return
		}
		writeJSON(w, app)
	})

	mux.HandleFunc("DELETE /api/apps/{name}", func(w http.ResponseWriter, r *http.Request) {
		if err := srv.Remove(r.PathValue("name")); err != nil {
			httpError(w, err)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})

	mux.HandleFunc("GET /api/apps/{name}/logs", func(w http.ResponseWriter, r *http.Request) {
		rc, err := srv.Logs(r.PathValue("name"), false)
		if err != nil {
			httpError(w, err)
			return
		}
		defer rc.Close()
		w.Header().Set("content-type", "text/plain; charset=utf-8")
		io.Copy(w, io.LimitReader(rc, 1<<20))
	})

	// --- service tokens ----------------------------------------------------
	mux.HandleFunc("GET /api/apps/{name}/tokens", func(w http.ResponseWriter, r *http.Request) {
		toks, err := srv.ListTokens(r.PathValue("name"))
		if err != nil {
			httpError(w, err)
			return
		}
		if toks == nil {
			toks = []api.Token{}
		}
		writeJSON(w, toks)
	})
	mux.HandleFunc("POST /api/apps/{name}/tokens", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Label string `json:"label"`
		}
		_ = decode(r, &body)
		// The plaintext secret rides back exactly once, here, then only its hash
		// is kept — same contract as `perch token issue`.
		t, err := srv.IssueToken(r.PathValue("name"), body.Label)
		if err != nil {
			httpError(w, err)
			return
		}
		writeJSON(w, t)
	})
	mux.HandleFunc("DELETE /api/apps/{name}/tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := srv.RevokeToken(r.PathValue("name"), r.PathValue("id")); err != nil {
			httpError(w, err)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})

	// --- secrets (names only on read; values are write-only and never logged) -
	mux.HandleFunc("GET /api/secrets", func(w http.ResponseWriter, r *http.Request) {
		refs, err := srv.SecretsList()
		if err != nil {
			httpError(w, err)
			return
		}
		if refs == nil {
			refs = []api.SecretRef{}
		}
		writeJSON(w, refs)
	})
	mux.HandleFunc("PUT /api/secrets/{scope}/{key}", func(w http.ResponseWriter, r *http.Request) {
		var body api.SecretSet
		if err := decode(r, &body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := srv.SecretSet(r.PathValue("scope"), r.PathValue("key"), body.Value); err != nil {
			httpError(w, err)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("DELETE /api/secrets/{scope}/{key}", func(w http.ResponseWriter, r *http.Request) {
		if err := srv.SecretDelete(r.PathValue("scope"), r.PathValue("key")); err != nil {
			httpError(w, err)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})

	return mux
}

// buildOverview composes the home tab payload from the live control plane.
func buildOverview(srv Server, m Metrics, info Info) Overview {
	o := Overview{Version: info.Version, Caddy: srv.ProxyStatus()}
	if !info.Started.IsZero() {
		o.Uptime = time.Since(info.Started).Round(time.Second).String()
	}

	apps, _ := srv.List()
	o.Apps = len(apps)
	for _, a := range apps {
		if a.Status == "ready" {
			o.Running++
		}
	}

	rep := srv.Doctor()
	o.Setup.Total = len(rep.Checks)
	o.Setup.Checks = make(map[string]bool, len(rep.Checks))
	for _, c := range rep.Checks {
		o.Setup.Checks[c.Name] = c.OK
		if c.OK {
			o.Setup.Passed++
		}
	}

	if m != nil {
		for _, s := range m.Snapshot() {
			o.Traffic.Requests += s.Requests
			o.Traffic.Status2xx += s.Status2xx
			o.Traffic.Status4xx += s.Status4xx
			o.Traffic.Status5xx += s.Status5xx
			if s.Requests > 0 {
				o.Traffic.ActiveHosts++
			}
		}
	}
	return o
}

func decode(r *http.Request, v any) error {
	defer r.Body.Close()
	return json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(v)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("content-type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// httpError maps a control-plane error to a status. Not-found-ish errors become
// 404 so the UI can distinguish a gone app from a real failure.
func httpError(w http.ResponseWriter, err error) {
	msg := err.Error()
	status := http.StatusInternalServerError
	if strings.Contains(msg, "not found") || strings.Contains(msg, "no such") {
		status = http.StatusNotFound
	}
	http.Error(w, msg, status)
}
