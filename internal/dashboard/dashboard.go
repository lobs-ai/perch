// Package dashboard is perch's measurement plane: a small in-process web app,
// served (dogfooded) at home.<private-tld>, that reads the same control plane
// and metrics the CLI does. It lists apps with live status, streams logs, shows
// per-app request metrics, and flips policy — all over a thin JSON API backing
// an embedded single-page app. It holds no state of its own.
package dashboard

import (
	_ "embed"
	"encoding/json"
	"io"
	"net/http"

	"github.com/rafe/perch/internal/api"
	"github.com/rafe/perch/internal/metrics"
)

//go:embed index.html
var indexHTML []byte

// Control is the slice of the daemon's control plane the dashboard needs.
type Control interface {
	List() ([]api.App, error)
	PatchPolicy(name string, p api.PolicyPatch) (api.App, error)
	Logs(name string, follow bool) (io.ReadCloser, error)
}

// Metrics provides the per-host traffic snapshot.
type Metrics interface {
	Snapshot() map[string]metrics.Stat
}

// Handler builds the dashboard HTTP handler.
func Handler(ctrl Control, m Metrics) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/html; charset=utf-8")
		w.Write(indexHTML)
	})
	mux.HandleFunc("GET /api/apps", func(w http.ResponseWriter, r *http.Request) {
		apps, err := ctrl.List()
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
	mux.HandleFunc("POST /api/apps/{name}/policy", func(w http.ResponseWriter, r *http.Request) {
		var p api.PolicyPatch
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		app, err := ctrl.PatchPolicy(r.PathValue("name"), p)
		if err != nil {
			httpError(w, err)
			return
		}
		writeJSON(w, app)
	})
	mux.HandleFunc("GET /api/apps/{name}/logs", func(w http.ResponseWriter, r *http.Request) {
		rc, err := ctrl.Logs(r.PathValue("name"), false)
		if err != nil {
			httpError(w, err)
			return
		}
		defer rc.Close()
		w.Header().Set("content-type", "text/plain; charset=utf-8")
		io.Copy(w, io.LimitReader(rc, 1<<20))
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("content-type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusInternalServerError)
}
