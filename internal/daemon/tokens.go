package daemon

import (
	"net/http"

	"github.com/rafe/perch/internal/api"
)

// registerTokens wires the per-app service-token surface. The literal "tokens"
// segment is more specific than the {action} wildcard, so these take precedence
// over the up/down/restart action route.
func (d *Daemon) registerTokens(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/apps/{name}/tokens", d.handleIssueToken)
	mux.HandleFunc("GET /v1/apps/{name}/tokens", d.handleListTokens)
	mux.HandleFunc("DELETE /v1/apps/{name}/tokens/{id}", d.handleRevokeToken)
}

func (d *Daemon) handleIssueToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Label string `json:"label"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	t, err := d.ctrl.IssueToken(r.PathValue("name"), body.Label)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, t) // Secret present here, once.
}

func (d *Daemon) handleListTokens(w http.ResponseWriter, r *http.Request) {
	toks, err := d.ctrl.ListTokens(r.PathValue("name"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	if toks == nil {
		toks = []api.Token{}
	}
	writeJSON(w, http.StatusOK, toks)
}

func (d *Daemon) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	if err := d.ctrl.RevokeToken(r.PathValue("name"), r.PathValue("id")); err != nil {
		writeAppErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
