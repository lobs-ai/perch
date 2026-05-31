package daemon

import (
	"net/http"

	"github.com/rafe/perch/internal/auth"
	"github.com/rafe/perch/internal/config"
	"github.com/rafe/perch/internal/doctor"
)

// registerDoctor wires POST /v1/doctor.
func (d *Daemon) registerDoctor(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/doctor", d.handleDoctor)
}

func (d *Daemon) handleDoctor(w http.ResponseWriter, r *http.Request) {
	httpsPort := d.ctrl.opts.HTTPSPort
	if httpsPort == 0 {
		httpsPort = 443
	}
	cfg := doctor.Config{
		PrivateTLD:      d.ctrl.opts.PrivateTLD,
		WildcardCert:    d.ctrl.opts.WildcardCert,
		WildcardKey:     d.ctrl.opts.WildcardKey,
		HTTPSPort:       httpsPort,
		CaddyStatus:     "down",
		AuthHost:        config.AuthHost,
		OAuthConfigured: d.oauthConfigured(),
		OIDCLive:        d.ctrl.opts.AuthBase != "",
	}
	if d.proxy != nil {
		cfg.CaddyStatus = d.proxy.Status()
	}
	writeJSON(w, http.StatusOK, doctor.Run(cfg))
}

// oauthConfigured reports whether the oauth scope holds all the Google
// credentials. It checks key presence only (via the names-only secrets list);
// values are never read here.
func (d *Daemon) oauthConfigured() bool {
	refs, err := d.ctrl.SecretsList()
	if err != nil {
		return false
	}
	have := map[string]bool{}
	for _, r := range refs {
		if r.Scope == auth.OAuthScope {
			have[r.Key] = true
		}
	}
	return have[auth.KeyClientID] && have[auth.KeyClientSecret] && have[auth.KeyCookieSecret]
}
