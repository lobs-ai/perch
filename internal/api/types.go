// Package api defines the wire contract between the perch CLI and the perchd
// daemon: the JSON types and the unix-socket HTTP client. Both sides import
// this package so the contract can't drift. The HTTP surface is versioned
// under /v1.
package api

import "time"

// Health is returned by GET /v1/health (CLI verb: status).
type Health struct {
	OK        bool   `json:"ok"`
	Version   string `json:"version"`
	Apps      int    `json:"apps"`
	Running   int    `json:"running"`
	Caddy     string `json:"caddy"` // "ok" | "down" | error text
	Uptime    string `json:"uptime"`
	PID       int    `json:"pid"`
	HTTPSPort int    `json:"https_port"` // edge HTTPS port (443, or a high port in dev mode)
}

// App is the canonical wire + storage record for a registered app. The
// registry persists it; the daemon returns it; the CLI renders it.
type App struct {
	Name      string    `json:"name"`
	Dir       string    `json:"dir"`
	Reach     string    `json:"reach"`
	Bindings  []string  `json:"bindings,omitempty"` // extra reaches served simultaneously
	Access    string    `json:"access"`
	Allow     []string  `json:"allow,omitempty"`
	Reauth    string    `json:"reauth,omitempty"`
	OpenPaths []string  `json:"open_paths,omitempty"`
	Secrets   []string  `json:"secrets,omitempty"`
	Run       string    `json:"run,omitempty"`
	Static    bool      `json:"static"`
	Port      int       `json:"port"`
	Status    string    `json:"status"`
	PID       int       `json:"pid,omitempty"`
	URL       string    `json:"url"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	// TokenHashes carries an app's live service-token hashes to the proxy
	// compiler. It is in-process only (never serialised to clients or stored as
	// a column) so token material doesn't ride the wire.
	TokenHashes []string `json:"-"`
}

// UpRequest registers (and by default starts) an app. Sent to POST /v1/apps.
// Dir is the project folder; the rest are explicit overrides on top of the
// folder's perch.toml.
type UpRequest struct {
	Dir     string `json:"dir"`
	Name    string `json:"name,omitempty"`
	Reach   string `json:"reach,omitempty"`
	Access  string `json:"access,omitempty"`
	Run     string `json:"run,omitempty"`
	Port    int    `json:"port,omitempty"`
	NoStart bool   `json:"no_start,omitempty"`
}

// PolicyPatch is the body of PATCH /v1/apps/{name}/policy. Pointer fields are
// "set if present"; AddAllow/DelAllow mutate the allowlist incrementally.
type PolicyPatch struct {
	Reach    *string  `json:"reach,omitempty"`
	Bindings []string `json:"bindings,omitempty"` // replace the binding set
	Access   *string  `json:"access,omitempty"`
	Allow    []string `json:"allow,omitempty"`
	AddAllow []string `json:"add_allow,omitempty"`
	DelAllow []string `json:"del_allow,omitempty"`
	Reauth   *string  `json:"reauth,omitempty"`
}

// Token is returned once, plaintext, when issued. Only the hash is stored.
type Token struct {
	ID         string    `json:"id"`
	App        string    `json:"app"`
	Label      string    `json:"label,omitempty"`
	Secret     string    `json:"secret,omitempty"` // plaintext, only on issue
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at,omitempty"`
	Revoked    bool      `json:"revoked"`
}

// SecretRef names a secret without its value (GET /v1/secrets never leaks values).
type SecretRef struct {
	Scope string `json:"scope"`
	Key   string `json:"key"`
}

// SecretSet is the body of PUT /v1/secrets/{scope}/{key}.
type SecretSet struct {
	Value string `json:"value"`
}

// DoctorCheck is one line of `perch doctor` output.
type DoctorCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"` // suggested command when not OK
}

// DoctorReport is the full result of POST /v1/doctor.
type DoctorReport struct {
	Checks []DoctorCheck `json:"checks"`
}

// Error is the body of any non-2xx response.
type Error struct {
	Error string `json:"error"`
}
