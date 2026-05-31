# AGENTS.md — perch

Working contract for anyone (human or agent) building `perch`. Read `README.md` first for the product vision; this file is the architecture, the invariants, and the conventions. When the two disagree, fix one of them — don't let them drift.

## What this is

A local-first hosting control plane. One CLI (`perch`) and one daemon (`perchd`, which embeds Caddy) take any project folder and serve it at an HTTPS URL with TLS, SSO, and injected secrets. Every app carries a **policy = `reach × access`** that selects which substrate (loopback / Tailscale / Cloudflare) and which auth rule apply. See `README.md` for the policy tables and `perch.toml` schema.

## Invariants — do not violate

These are load-bearing. Breaking one is a security bug, not a style nit.

1. **Apps bind `127.0.0.1` only.** Caddy is the sole ingress. Never bind `0.0.0.0` or a LAN/tailnet/public address from an app process — exposure is the proxy's job, decided by policy. The supervisor passes the port via `$PORT`; the app must bind loopback on it.
2. **Identity is established once, at the edge.** Caddy **strips all inbound `X-Perch-*` headers**, then sets them from the verified session. Backends trust those headers *only* because of invariant #1. Never trust a client-supplied identity header anywhere.
3. **Don't hand-roll auth or crypto.** Web identity = Google OIDC via oauth2-proxy. Device identity = Tailscale `whois`. Verify signed assertions; never implement token signing, password handling, or session crypto yourself.
4. **Authentication ≠ authorization.** The IdP/Tailscale answers *who* (and you must require `email_verified` for OIDC). The `access` policy answers *allowed*. Check the verified identity against policy as a separate step. Keep the two code paths distinct.
5. **Secrets never appear unencrypted in git, logs, or errors.** At rest: SOPS + age. In transit to the app: env vars set by the supervisor at start. Scrub secret values from log lines and error messages.
6. **Safe by default.** A new app is `private` + `me`. `access` derives from `reach` unless overridden. `open` and `open_paths` are *always* explicit — never a fallback, never inferred.
7. **The CLI is the only UX.** Every capability is a `perch` subcommand. Lifecycle verbs are exactly `start` / `stop` / `restart` / `status` (project-wide convention — `restart` rebuilds, `start --build` rebuilds before starting). Don't invent `run`/`up`/`serve` as lifecycle synonyms (`up` exists, but for *bringing one app online*, not for the daemon).

## Architecture

- **`perch` (CLI)** — argument parsing, talks to `perchd` over a local socket. Subcommands: `start/stop/restart/status` (daemon, via `bin/perch`), `new`, `up`, `down`, `restart <app>`, `rm`, `publish`, `share`, `private`, `bind`, `secrets`, `token`, `ls`, `logs`, `open`, `doctor`, `backup`, and `i` (interactive menu). On a terminal, bare `perch` opens the interactive menu; piped/scripted it prints help. Interactive helpers live in `prompt.go`/`interactive.go`.
- **`perchd` (daemon)** — embeds Caddy as a library and owns:
  - **registry** — sqlite: apps, their `perch.toml` policies, assigned ports, status.
  - **policy compiler** — turns `reach × access` into concrete Caddy routes, listeners, cert sources, and forward-auth rules.
  - **supervisor** — starts/stops/health-checks app processes and Docker containers; allocates a free loopback port and passes it via `$PORT`; captures logs.
  - **secrets** — resolves SOPS+age scopes for an app and injects them as env at start.
  - **proxy** — programs the embedded Caddy in-process from the compiled policy.
  - **metrics** — tails Caddy's JSON access log into per-app traffic counters (best-effort, in-memory).
  - **activator** — loopback front door for lazy start: stopped apps are routed here and woken on first request.
  - **dashboard** — the owner-only admin home page at `home.<private-tld>`. A *thin view* over the control plane: it drives the same `Control` methods the CLI does (via the `dashboard.Server` interface) and holds no state of its own. The doctor check set is assembled once in `Control.Doctor()` so the CLI and dashboard never diverge.

**Request flow:** client → Caddy (TLS terminate / tunnel ingress) → forward-auth (oauth2-proxy for web, `whois` for tailnet) → strip+inject `X-Perch-*` → `127.0.0.1:PORT` supervised app. See the diagram in `README.md`.

## Policy → mechanism mapping

| policy field | compiles to |
|---|---|
| `reach=private` | dnsmasq name, mkcert cert, Caddy loopback listener |
| `reach=tailnet` | MagicDNS name, `tailscale cert`, Caddy tailnet listener |
| `reach=public` | Cloudflare DNS, cloudflared tunnel ingress, TLS at CF edge |
| `access=me` / `allowlist` | oauth2-proxy (Google), email check against you / `allow[]` |
| `access=tailnet` | Tailscale `whois` identity, no OIDC |
| `access=service-token` | verify signed bearer token (issued by `perch token`) |
| `access=open` | no forward-auth (explicit only) |
| `reauth="5m"` | force fresh OIDC re-auth when session age > duration |
| `open_paths=[…]` | per-path forward-auth bypass; provider-signature verification is the app's job |

## Tech stack & why

- **Go** — single static binary, strong for daemons/proxies, lets us embed Caddy.
- **Caddy** (`caddyserver/caddy/v2`) embedded as a library — proxy + TLS + on-demand certs, programmed in-process. No second daemon to babysit.
- **oauth2-proxy** — Google OIDC forward-auth; run as a managed subprocess wired via Caddy `forward_auth`.
- **Tailscale** (`tsnet` / `caddy-tailscale`) — tailnet listener + device identity.
- **cloudflared** — managed subprocess for public reach (named tunnel).
- **SQLite** — registry. Prefer a pure-Go driver (`modernc.org/sqlite`) to avoid cgo.
- **SOPS + age** — secrets at rest, committable encrypted.
- **mkcert + dnsmasq** — local TLS + wildcard DNS (one-time bootstrap).

## Repo layout (target)

```
perch/
├── bin/perch                 # single entry CLI (thin; dispatches to cmd/perch)
├── cmd/
│   ├── perch/                # CLI entrypoint
│   └── perchd/               # daemon entrypoint (embeds Caddy; wires everything)
├── internal/
│   ├── api/                 # CLI↔daemon wire types + unix-socket client (/v1)
│   ├── cli/                 # subcommands + interactive menu (prompt/interactive.go)
│   ├── config/              # paths + well-known constants ($PERCH_HOME)
│   ├── daemon/              # /v1 HTTP API + Control (orchestration core)
│   ├── registry/            # sqlite: apps, policies, ports, status, tokens
│   ├── policy/              # reach × access schema + compile to mechanism
│   ├── proxy/               # program embedded Caddy routes (+ authz/ module)
│   ├── authz/               # the access decision (authn ≠ authz)
│   ├── auth/                # oauth2-proxy + Google OIDC glue, header contract
│   ├── tailnet/             # Tailscale status + whois identity
│   ├── cloudflare/          # cloudflared tunnel (public reach ingress)
│   ├── secrets/             # SOPS + age resolve/inject
│   ├── token/               # service-token mint/hash
│   ├── supervisor/          # process + docker lifecycle, $PORT, health, logs
│   ├── detect/              # stack autodetection (node/python/static/docker)
│   ├── scaffold/            # `perch new` templates (embedded) + writer
│   ├── metrics/             # access-log → per-app traffic counters
│   ├── activator/           # lazy-start front door
│   ├── doctor/              # read-only environment checks + fix hints
│   └── dashboard/           # owner-only admin home page (embedded SPA + JSON API)
├── README.md
├── AGENTS.md
└── CLAUDE.md
```

## Build / test / run

The `bin/perch` entry is the project's single lifecycle script (per the project-wide `bin/` convention); `bin/build` is the canonical builder it delegates to.

```bash
bin/build                      # rebuild perch + perchd into $PERCH_HOME/bin
bin/build --all                # also `go build ./...` (compile every package)
bin/build --check              # build, then `go vet ./...` and `go test ./...`
bin/perch start [--build]      # start perchd (+ embedded Caddy); --build rebuilds first
bin/perch restart              # stop + rebuild + start
bin/perch status               # is the daemon up? what's running?
bin/perch stop                 # clean shutdown
bin/perch doctor               # verify one-time bootstrap (dns, certs, tunnel, oauth, age)
```

## Conventions

- Match surrounding Go style; keep packages small and single-purpose (see layout). No premature interfaces.
- Errors wrap context (`fmt.Errorf("...: %w", err)`); the daemon logs structured lines, never secret values.
- The policy schema is the contract between CLI and daemon — change it in `internal/policy` and update `README.md`'s `perch.toml` table in the same change.
- Autodetection lives in `internal/detect` and must be overridable by explicit `perch.toml` fields. Convention over config, but never config-impossible.
- Anything that bounds behavior silently (port ranges, idle-out, retry caps) gets logged, not hidden.

## Status & next step

**Built through M10**, plus an ease-of-use layer: the spine, secrets, auth, all three reaches (private/tailnet/public) with multi-binding, scaffolding, access-log metrics, lazy start / idle-out / backup, the owner-only **dashboard** at `home.perch.test`, and an **interactive CLI** (`perch i`). `go build ./...` and `go test ./...` are green.

When extending the UX, keep the two front doors in sync: a new capability is a `Control` method, exposed as both a `perch` subcommand and (where it makes sense) a `dashboard.Server` method + endpoint + tab control — not a parallel code path. The dashboard stays a thin view; orchestration lives in `Control`.

## Glossary

- **reach** — how far an app is exposed: `private` / `tailnet` / `public`.
- **access** — who may reach it: `me` / `allowlist` / `tailnet` / `service-token` / `open`.
- **policy** — an app's `reach × access` (+ `reauth`, `open_paths`); compiled by `perchd` into routes/certs/auth.
- **the edge** — the embedded Caddy instance; the single ingress and the only place identity is confirmed.
- **the spine** — CLI + daemon + registry + supervisor + embedded Caddy for `private` reach; everything else hangs off it.
