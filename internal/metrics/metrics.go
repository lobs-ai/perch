// Package metrics turns Caddy's per-request access log into a small in-memory
// view of traffic per app: request counts, status-class buckets, and average
// latency. perchd tails the JSON access log the compiler points Caddy at; the
// dashboard reads Snapshot(). It is best-effort observability, not billing —
// counters live in memory and reset with the daemon.
package metrics

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Stat is the rolling counters for one host (app).
type Stat struct {
	Requests   int64   `json:"requests"`
	Status2xx  int64   `json:"status_2xx"`
	Status3xx  int64   `json:"status_3xx"`
	Status4xx  int64   `json:"status_4xx"`
	Status5xx  int64   `json:"status_5xx"`
	AvgMs        float64 `json:"avg_ms"`
	LastStatus   int     `json:"last_status"`
	LastSeenUnix int64   `json:"last_seen_unix"` // for idle-out

	totalMs float64
}

// Aggregator accumulates per-host stats from access-log lines.
type Aggregator struct {
	mu     sync.Mutex
	byHost map[string]*Stat
}

// New returns an empty aggregator.
func New() *Aggregator { return &Aggregator{byHost: map[string]*Stat{}} }

// Snapshot returns a copy of the current per-host stats, keyed by host.
func (a *Aggregator) Snapshot() map[string]Stat {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[string]Stat, len(a.byHost))
	for h, s := range a.byHost {
		cp := *s
		if cp.Requests > 0 {
			cp.AvgMs = cp.totalMs / float64(cp.Requests)
		}
		out[h] = cp
	}
	return out
}

// record folds one request into the host's counters.
func (a *Aggregator) record(host string, status int, ms float64) {
	if host == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.byHost[host]
	if s == nil {
		s = &Stat{}
		a.byHost[host] = s
	}
	s.Requests++
	s.totalMs += ms
	s.LastStatus = status
	s.LastSeenUnix = time.Now().Unix()
	switch {
	case status >= 500:
		s.Status5xx++
	case status >= 400:
		s.Status4xx++
	case status >= 300:
		s.Status3xx++
	case status >= 200:
		s.Status2xx++
	}
}

// accessLine is the subset of a Caddy JSON access entry we consume.
type accessLine struct {
	Msg      string  `json:"msg"`
	Status   int     `json:"status"`
	Duration float64 `json:"duration"` // seconds
	Request  struct {
		Host string `json:"host"`
	} `json:"request"`
}

// Tail follows the access log at path (creating it if absent), folding each
// "handled request" line into the counters until ctx-less stop. It blocks; run
// it in a goroutine. It survives the file not existing yet.
func (a *Aggregator) Tail(path string, stop <-chan struct{}) {
	var f *os.File
	for f == nil {
		var err error
		f, err = os.Open(path)
		if err != nil {
			select {
			case <-stop:
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
	defer f.Close()
	reader := bufio.NewReader(f)
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			a.ingest(line)
		}
		if err == io.EOF {
			select {
			case <-stop:
				return
			case <-time.After(300 * time.Millisecond):
			}
			continue
		}
		if err != nil {
			return
		}
	}
}

func (a *Aggregator) ingest(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	var e accessLine
	if err := json.Unmarshal([]byte(line), &e); err != nil {
		return
	}
	if e.Request.Host == "" {
		return
	}
	host := e.Request.Host
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i] // strip any :port
	}
	a.record(host, e.Status, e.Duration*1000)
}
