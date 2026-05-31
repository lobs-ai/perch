# CLAUDE.md — perch

**`AGENTS.md` is the source of truth** for architecture, the policy model, repo layout, and conventions. Read it before working here. This file is the short, Claude-specific layer on top.

## What this is

A local-first hosting control plane: `perch` (CLI) + `perchd` (daemon embedding Caddy) serve any project folder at an HTTPS URL with TLS, Google-OAuth SSO, and injected secrets. Each app has a **policy = `reach × access`** (see `README.md`).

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
bin/perch start [--build]   # start the daemon
bin/perch restart           # stop + rebuild + start
bin/perch stop | status
bin/perch doctor            # verify one-time bootstrap
go build ./...  &&  go test ./...
```

## Working notes

- **Stack is Go + embedded Caddy.** If the user wanted Bun/TS instead, this is the file to flag it — it hasn't been built yet.
- **Status:** design complete, no code. Next is the spine (roadmap step 1 in `README.md`): CLI ↔ daemon, registry, autodetect, supervisor, embedded Caddy, `private` reach. Build that before secrets/auth/other reaches.
- Changing the policy schema means editing `internal/policy` **and** the `perch.toml` table in `README.md` in the same change — keep them in sync.
- Confirm before: anything that runs with `sudo` (dns/cert/resolver bootstrap), anything that registers an OAuth client or touches Cloudflare/Tailscale accounts, or anything that would expose an app beyond `private`.
