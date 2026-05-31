package daemon

import (
	"net/http"
)

// registerDoctor wires POST /v1/doctor.
func (d *Daemon) registerDoctor(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/doctor", d.handleDoctor)
}

// handleDoctor runs the environment checks. The check set is assembled by the
// control plane (Control.Doctor) so the CLI and dashboard never diverge.
func (d *Daemon) handleDoctor(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, d.ctrl.Doctor())
}
