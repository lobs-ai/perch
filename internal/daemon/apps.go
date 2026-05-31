package daemon

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/rafe/perch/internal/api"
	"github.com/rafe/perch/internal/registry"
)

// registerApps wires the /v1/apps surface. Policy PATCH is added by M7.
func (d *Daemon) registerApps(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/apps", d.handleListApps)
	mux.HandleFunc("GET /v1/apps/{name}", d.handleGetApp)
	mux.HandleFunc("POST /v1/apps", d.handleUpApp)
	mux.HandleFunc("DELETE /v1/apps/{name}", d.handleDeleteApp)
	mux.HandleFunc("POST /v1/apps/{name}/{action}", d.handleAction)
	mux.HandleFunc("GET /v1/apps/{name}/logs", d.handleLogs)
	mux.HandleFunc("PATCH /v1/apps/{name}/policy", d.handlePatchPolicy)
}

func (d *Daemon) handleListApps(w http.ResponseWriter, r *http.Request) {
	apps, err := d.ctrl.List()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if apps == nil {
		apps = []api.App{}
	}
	writeJSON(w, http.StatusOK, apps)
}

func (d *Daemon) handleGetApp(w http.ResponseWriter, r *http.Request) {
	a, err := d.ctrl.Get(r.PathValue("name"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (d *Daemon) handleUpApp(w http.ResponseWriter, r *http.Request) {
	var req api.UpRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Dir == "" {
		writeErr(w, http.StatusBadRequest, "dir is required")
		return
	}
	a, err := d.ctrl.Register(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, a)
}

func (d *Daemon) handleDeleteApp(w http.ResponseWriter, r *http.Request) {
	if err := d.ctrl.Remove(r.PathValue("name")); err != nil {
		writeAppErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleAction runs up|down|restart on an app (POST /v1/apps/{name}/{action}).
func (d *Daemon) handleAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	switch action {
	case "up", "down", "restart":
	default:
		writeErr(w, http.StatusNotFound, "unknown action: "+action)
		return
	}
	a, err := d.ctrl.Action(r.PathValue("name"), action)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// handlePatchPolicy applies a policy change (PATCH /v1/apps/{name}/policy).
func (d *Daemon) handlePatchPolicy(w http.ResponseWriter, r *http.Request) {
	var patch api.PolicyPatch
	if err := decodeJSON(r, &patch); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a, err := d.ctrl.PatchPolicy(r.PathValue("name"), patch)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// handleLogs streams an app's captured output (GET …/logs?follow=1). With
// follow, output is flushed as it arrives until the client disconnects.
func (d *Daemon) handleLogs(w http.ResponseWriter, r *http.Request) {
	follow := r.URL.Query().Get("follow") != ""
	rc, err := d.ctrl.Logs(r.PathValue("name"), follow)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	defer rc.Close()

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	// Close the reader when the client goes away so a follow tail unblocks.
	if follow {
		go func() {
			<-r.Context().Done()
			rc.Close()
		}()
	}

	buf := make([]byte, 4096)
	for {
		n, err := rc.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

// --- shared helpers --------------------------------------------------------

func decodeJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	return nil
}

func writeAppErr(w http.ResponseWriter, err error) {
	if errors.Is(err, registry.ErrNotFound) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}
