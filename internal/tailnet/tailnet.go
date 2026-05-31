// Package tailnet is a thin wrapper over the local `tailscale` CLI: it reports
// the node's tailnet identity (suffix, self name, up/down) and resolves the
// Tailscale user behind a connection via `tailscale whois`. We deliberately do
// not vendor the tailscale.com Go module (it is large and pins a newer
// toolchain); the CLI + LocalAPI give us identity without that weight.
//
// Per-app tsnet nodes (each app as its own name.<tailnet>.ts.net with a
// Tailscale-issued cert) require the tailscale.com library and a tailnet auth
// key, which is an account action — that piece is intentionally left to an
// explicit, confirmed bootstrap. What lives here is the dep-free identity and
// status layer the authz gate and compiler need.
package tailnet

import (
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"
)

// Status summarises the local node's tailnet membership.
type Status struct {
	Up      bool   // backend is Running
	SelfDNS string // this node's MagicDNS name, no trailing dot
	Suffix  string // tailnet MagicDNS suffix, e.g. taild4b1e9.ts.net
}

// Identity is the Tailscale user behind a connection (from whois).
type Identity struct {
	LoginName   string // e.g. you@gmail.com
	DisplayName string // e.g. your name
	NodeName    string // peer node MagicDNS name
}

// GetStatus runs `tailscale status --json` and summarises it.
func GetStatus() (Status, error) {
	out, err := run("status", "--json")
	if err != nil {
		return Status{}, err
	}
	return parseStatus(out)
}

func parseStatus(b []byte) (Status, error) {
	var raw struct {
		BackendState   string `json:"BackendState"`
		MagicDNSSuffix string `json:"MagicDNSSuffix"`
		Self           struct {
			DNSName string `json:"DNSName"`
		} `json:"Self"`
		CurrentTailnet *struct {
			MagicDNSSuffix string `json:"MagicDNSSuffix"`
		} `json:"CurrentTailnet"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return Status{}, fmt.Errorf("parse tailscale status: %w", err)
	}
	suffix := raw.MagicDNSSuffix
	if suffix == "" && raw.CurrentTailnet != nil {
		suffix = raw.CurrentTailnet.MagicDNSSuffix
	}
	return Status{
		Up:      raw.BackendState == "Running",
		SelfDNS: strings.TrimSuffix(raw.Self.DNSName, "."),
		Suffix:  strings.TrimSuffix(suffix, "."),
	}, nil
}

// Whois resolves the Tailscale user behind remoteAddr ("ip" or "ip:port").
// It returns an error if the address isn't a tailnet peer.
func Whois(remoteAddr string) (Identity, error) {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	out, err := run("whois", "--json", host)
	if err != nil {
		return Identity{}, err
	}
	return parseWhois(out)
}

func parseWhois(b []byte) (Identity, error) {
	var raw struct {
		Node struct {
			Name string `json:"Name"`
		} `json:"Node"`
		UserProfile struct {
			LoginName   string `json:"LoginName"`
			DisplayName string `json:"DisplayName"`
		} `json:"UserProfile"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return Identity{}, fmt.Errorf("parse tailscale whois: %w", err)
	}
	if raw.UserProfile.LoginName == "" {
		return Identity{}, fmt.Errorf("no tailnet user for address")
	}
	return Identity{
		LoginName:   raw.UserProfile.LoginName,
		DisplayName: raw.UserProfile.DisplayName,
		NodeName:    strings.TrimSuffix(raw.Node.Name, "."),
	}, nil
}

// run executes the tailscale CLI with a short timeout.
func run(args ...string) ([]byte, error) {
	if _, err := exec.LookPath("tailscale"); err != nil {
		return nil, fmt.Errorf("tailscale CLI not found")
	}
	cmd := exec.Command("tailscale", args...)
	done := make(chan struct{})
	var out []byte
	var runErr error
	go func() {
		out, runErr = cmd.Output()
		close(done)
	}()
	select {
	case <-done:
		return out, runErr
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		return nil, fmt.Errorf("tailscale %s timed out", strings.Join(args, " "))
	}
}
