package daemon

import (
	"net/http"

	"github.com/rafe/perch/internal/api"
)

// registerSecrets wires the /v1/secrets surface. GET returns names only; PUT
// and DELETE manage a single scope/key. Values flow in on PUT bodies and are
// never returned.
func (d *Daemon) registerSecrets(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/secrets", d.handleListSecrets)
	mux.HandleFunc("PUT /v1/secrets/{scope}/{key}", d.handleSetSecret)
	mux.HandleFunc("DELETE /v1/secrets/{scope}/{key}", d.handleDelSecret)
}

func (d *Daemon) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	refs, err := d.ctrl.SecretsList()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if refs == nil {
		refs = []api.SecretRef{}
	}
	writeJSON(w, http.StatusOK, refs)
}

func (d *Daemon) handleSetSecret(w http.ResponseWriter, r *http.Request) {
	var body api.SecretSet
	if err := decodeJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := d.ctrl.SecretSet(r.PathValue("scope"), r.PathValue("key"), body.Value); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (d *Daemon) handleDelSecret(w http.ResponseWriter, r *http.Request) {
	if err := d.ctrl.SecretDelete(r.PathValue("scope"), r.PathValue("key")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
