// Package activator implements perch's lazy-start front door. The compiler
// routes a registered-but-stopped app to this in-process handler instead of a
// dead upstream. On the first request the activator wakes the app (which starts
// it and recompiles so Caddy then routes directly), waits for it to become
// ready, and reverse-proxies the request through. Subsequent requests skip the
// activator entirely.
package activator

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
)

// Waker starts an app by name and returns its loopback port once ready.
type Waker interface {
	Wake(name string) (int, error)
}

// Handler wakes apps and proxies the triggering request.
type Handler struct {
	waker    Waker
	suffixes []string // host suffixes to strip → app name (perch.test, ts.net, …)
	log      *slog.Logger
}

// New builds the activator handler. suffixes are matched longest-first so a
// tailnet suffix (taild….ts.net) wins over a bare tld.
func New(waker Waker, suffixes []string, log *slog.Logger) *Handler {
	if log == nil {
		log = slog.Default()
	}
	// Sort longest-first for correct suffix stripping.
	sorted := append([]string(nil), suffixes...)
	for i := range sorted {
		for j := i + 1; j < len(sorted); j++ {
			if len(sorted[j]) > len(sorted[i]) {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}
	return &Handler{waker: waker, suffixes: sorted, log: log}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := h.appName(r.Host)
	if name == "" {
		http.Error(w, "perch: unknown app", http.StatusBadGateway)
		return
	}
	port, err := h.waker.Wake(name)
	if err != nil {
		h.log.Warn("wake failed", "app", name, "err", err)
		http.Error(w, fmt.Sprintf("perch: %s is starting and didn't come up in time — retry shortly", name), http.StatusBadGateway)
		return
	}
	if port == 0 {
		http.Error(w, "perch: nothing to proxy", http.StatusBadGateway)
		return
	}
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{
		Scheme: "http",
		Host:   "127.0.0.1:" + strconv.Itoa(port),
	})
	proxy.ServeHTTP(w, r)
}

// appName strips a known host suffix to recover the app name.
func (h *Handler) appName(host string) string {
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	for _, suf := range h.suffixes {
		if suf == "" {
			continue
		}
		if strings.HasSuffix(host, "."+suf) {
			return strings.TrimSuffix(host, "."+suf)
		}
	}
	return ""
}
