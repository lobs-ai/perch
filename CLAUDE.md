# CLAUDE.md — perch

**`AGENTS.md` is the source of truth** for architecture, the policy model, repo layout, and conventions. Read it before working here. This file is the short, Claude-specific layer on top.

## What this is

A local-first hosting control plane: `perch` (CLI) + `perchd` (daemon embedding Caddy) serve any project folder at an HTTPS URL with TLS, Google-OAuth SSO, and injected secrets. Each app has a **policy = `reach × access`** (see `README.md`). Two front doors over one control plane: the CLI (with an interactive menu, `perch i`) and the owner-only **dashboard** at `home.perch.test`.

## Never break these (full list + rationale in AGENTS.md)

1. Apps bind **`127.0.0.1` only** — Caddy is the sole ingress.
2. Caddy **strips inbound `X-Perch-*`** then sets the verified one; backends trust it *only* because apps are loopback-only. Never trust a client-supplied identity header.
3. **Don't hand-roll auth/crypto** — Google OIDC via oauth2-proxy for web, Tailscale `whois` for devices. Verify, don't implement.
4. Authentication ≠ authorization; require `email_verified`; check identity against the `access` policy separately.
5. Secrets: SOPS+age at rest, env at runtime — **never in git, logs, or error messages**.
6. **Safe by default:** new apps are `private` + `me`; `open`/`open_paths` are always explicit.

## Running it

Single lifecycle script per the user's `bin/` convention:

```bash
bin/build [--all|--check]   # canonical builder (perch + perchd → $PERCH_HOME/bin)
bin/perch start [--build]   # start the daemon (--build rebuilds via bin/build first)
bin/perch restart           # stop + rebuild + start
bin/perch stop | status
bin/perch doctor            # verify one-time bootstrap
bin/perch i                 # interactive menu (or just `perch` in a terminal)
go build ./...  &&  go test ./...
```

The dashboard rides along with the daemon — once `perchd` is up, it's at `https://home.perch.test` (owner-only, behind your SSO). To eyeball UI changes without the full DNS/cert bootstrap, mount `dashboard.Handler` against a fake `Server` in a throwaway `cmd/` program (or extend `internal/dashboard/dashboard_test.go`).

## Working notes

- **Stack is Go + embedded Caddy.** If the user wanted Bun/TS instead, this is the file to flag it.
- **Status:** built through M10 + an ease-of-use layer (dashboard + interactive CLI); `go build`/`go test` green. See `AGENTS.md` "Status & next step".
- **Two front doors, one core.** New capabilities go on `daemon.Control`, then get exposed as a `perch` subcommand *and* (where it fits) a `dashboard.Server` method + endpoint. Don't fork logic between CLI and dashboard — the dashboard is a thin view. The doctor check set lives in `Control.Doctor()` for exactly this reason.
- Changing the policy schema means editing `internal/policy` **and** the `perch.toml` table in `README.md` in the same change — keep them in sync.
- The dashboard reads secret *names* only and treats values as write-only; never return or log a secret value from a handler.
- Confirm before: anything that runs with `sudo` (dns/cert/resolver bootstrap), anything that registers an OAuth client or touches Cloudflare/Tailscale accounts, or anything that would expose an app beyond `private`.
