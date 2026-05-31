# PLAN.md — perch build plan

The full arc, M0 → M10. Each milestone is independently shippable, has a **Done when** gate, and builds on the ones before it. `README.md` is the *what*; `AGENTS.md` is the *contract*; this is the *how and in what order*.

Treat the **Contracts** section as frozen interfaces — milestones depend on them. If a contract has to change, change it there first and update every dependent milestone in the same pass.

---

## How to follow this

- Milestones are sequential on the **critical path** (see end). Within a milestone, tasks can interleave.
- Each milestone: **Goal · Builds (packages) · Tasks · Done when · Risks**.
- Size key (rough, solo): **S** ≈ ½ day · **M** ≈ 1–2 days · **L** ≈ 3–5 days.
- Don't start a milestone until the previous **Done when** passes. The security gates in each milestone are not optional.

## Decisions locked

| Decision | Choice | Note |
|---|---|---|
| Language | Go | single binary, embeds Caddy |
| Proxy/TLS | **Caddy embedded as a library** | programmed in-process, no second daemon |
| Web identity | **Google OIDC via oauth2-proxy** | authN only; authZ is ours |
| Device identity | Tailscale `whois` | tailnet reach, no prompt |
| Private TLD | **`*.perch.test`** | ⚠️ corrected from `.local` (mDNS conflict) |
| Public domain | `*.perch.dev` via Cloudflare Tunnel | TLS at CF edge, one wildcard tunnel |
| Local certs | mkcert | trusted in browsers, offline |
| Local DNS | dnsmasq + `/etc/resolver/perch.test` | one-time bootstrap |
| Registry | SQLite, pure-Go (`modernc.org/sqlite`) | no cgo |
| Secrets | SOPS + age | committable-encrypted; env at runtime |
| CLI↔daemon | JSON/HTTP over unix socket | `~/.perch/perchd.sock`; dashboard reuses it |

---

## System overview (recap)

Two binaries: **`perch`** (thin CLI) and **`perchd`** (daemon embedding Caddy). perchd owns a SQLite **registry** of apps + policies, a **policy compiler** that turns `reach × access` into Caddy routes/certs/auth, a **supervisor** for app processes/containers, and a **secrets** resolver. Request path: client → Caddy (TLS/tunnel ingress) → forward-auth → strip+inject `X-Perch-*` → `127.0.0.1:PORT`. See diagrams in `README.md`.

---

## Contracts (frozen interfaces)

### Policy (`perch.toml`)
Schema is in `README.md`. Canonical Go type lives in `internal/policy`:

```go
type Policy struct {
    Name      string   // subdomain; default = dir name
    Run       string   // start cmd; default = autodetected
    Port      int      // 0 = auto-assign
    Reach     string   // private | tailnet | public        (default private)
    Access    string   // me | allowlist | tailnet | service-token | open
    Allow     []string // emails, for access=allowlist
    Reauth    string   // e.g. "5m"; "" = none
    OpenPaths []string // auth-exempt path globs
    Secrets   []string // secret scopes to inject
}
```
**Default coupling:** empty `Access` derives from `Reach` — private→`me`, tailnet→`tailnet`, public→`me`. `open`/`open_paths` are never inferred.

### Env passed to every app (set by supervisor at start)
| var | meaning |
|---|---|
| `PORT` | loopback port the app MUST bind on `127.0.0.1` |
| `PERCH_APP` | app name |
| `PERCH_URL` | primary URL |
| `PERCH_REACH` / `PERCH_ACCESS` | active policy |
| *(resolved secrets)* | `KEY=VALUE` for each key in the app's scopes + `global` |

### Identity headers (set by Caddy on the request to the app, after auth)
`X-Perch-Email`, `X-Perch-User`, `X-Perch-Name`, `X-Perch-Via` (`oidc`|`tailnet`|`token`|`loopback`).
**All inbound `X-Perch-*` are stripped by Caddy before these are set.** (Invariant #2.)

### perchd API (`~/.perch/perchd.sock`, JSON/HTTP, versioned `/v1`)
| method · path | CLI verb |
|---|---|
| `GET /v1/health` | `status` |
| `GET /v1/apps` · `GET /v1/apps/{name}` | `ls` |
| `POST /v1/apps` (dir + overrides) | `up` (register + start) |
| `POST /v1/apps/{name}/{up\|down\|restart}` | `up`/`down`/`restart` |
| `PATCH /v1/apps/{name}/policy` | `publish`/`share`/`private` |
| `DELETE /v1/apps/{name}` | `rm` |
| `GET /v1/apps/{name}/logs?follow=1` | `logs` |
| `POST /v1/apps/{name}/tokens` · `DELETE …/tokens/{id}` | `token issue`/`revoke` |
| `GET /v1/secrets` (names only) · `PUT /v1/secrets/{scope}/{key}` · `DELETE …` | `secrets` |
| `POST /v1/doctor` | `doctor` |

### Registry (SQLite)
```sql
apps(name PK, dir, reach, access, allow_json, reauth, open_paths_json,
     secrets_json, run, static INT, port INT, status, pid, created_at, updated_at)
tokens(id PK, app, hash, label, created_at, last_used_at, revoked INT)
```
`status ∈ {stopped, starting, ready, unhealthy, crashed}`.

---

## Milestones

### M0 — Repo & skeleton — **S**
**Goal:** the two binaries exist, talk over the socket, and Caddy boots embedded (empty).
**Builds:** `cmd/perch`, `cmd/perchd`, `bin/perch`, module + tooling.
**Tasks:**
- `go mod init`; pin Caddy v2 + `modernc.org/sqlite`; blank-import Caddy standard modules.
- `cmd/perchd`: start, bind unix socket, serve `GET /v1/health`, `caddy.Run` with an empty HTTP app, graceful shutdown on SIGTERM.
- `cmd/perch`: socket client; `status` hits `/v1/health`.
- `bin/perch`: lifecycle wrapper — `start [--build]`, `stop`, `restart` (stop + rebuild + start), `status`. Daemonize via launchd plist or a pid-file + background; `--build` runs `go build`.
- CI: `go vet ./... && go build ./... && go test ./...`.
**Done when:** `bin/perch start` → daemon up; `bin/perch status` → "up, 0 apps, caddy ok"; `bin/perch stop` → clean. Caddy serving on its admin-less embedded config.
**Risks:** exact embedded-reload API (`caddy.Run` vs `caddy.Load`) — spike in S1.

### M1 — Registry & app model — **S**
**Goal:** durable app records, CRUD over the API.
**Builds:** `internal/registry`, `internal/policy`.
**Tasks:** SQLite schema + migrations; `Policy` type + TOML load/merge-with-defaults + the reach→access derivation; API `GET/POST/DELETE /v1/apps`; `perch ls` (table: name, reach, access, status, url).
**Done when:** register an app via API → appears in `perch ls` → survives `bin/perch restart`.
**Risks:** none material.

### M2 — Detection & supervisor — **M**
**Goal:** `perch up` actually runs a project and supervises it; static sites need no process.
**Builds:** `internal/detect`, `internal/supervisor`.
**Tasks:**
- `detect`: returns a `RunSpec{Cmd, Args, Static, Dir, HealthPath}` from files present — `package.json` (scripts + lockfile → pm), `pyproject/requirements`, `go.mod`, `Dockerfile`/`compose`, bare `index.html`/`public/` → static. Overridable by `Policy.Run`.
- `supervisor`: allocate free loopback port; start child with the env contract (no secrets yet); capture stdout/stderr → ring buffer + `~/.perch/logs/<app>.log`; TCP/HTTP health check with backoff → set `status`; auto-restart on crash with capped backoff; `down`/`restart`.
- Docker path: `docker build` + `docker run -p 127.0.0.1:PORT:<c> --env …`.
- API: `up/down/restart`, `logs?follow`.
**Done when:** `perch up` in a Node app → running on a loopback port, `status=ready`; `perch logs -f` streams; `perch down` stops it; a static dir registers with `static=1` and no process.
**Risks:** health-check heuristics per stack; Docker optionality (degrade gracefully if no Docker).

### M3 — Proxy: **private reach end-to-end** (the spine) — **M**
**Goal:** the headline DX — `cd app && perch up` → trusted HTTPS URL.
**Builds:** `internal/proxy`; bootstrap in `doctor` (DNS/cert).
**Tasks:**
- One-time bootstrap (in `perch init`/`doctor`, sudo, idempotent): install dnsmasq, write `address=/perch.test/127.0.0.1`, write `/etc/resolver/perch.test`; `mkcert -install` + `mkcert "*.perch.test"`.
- `proxy.Compile(apps) -> caddy JSON`: per app a host route `@host name.perch.test` → `reverse_proxy 127.0.0.1:PORT` (or `file_server` rooted at dir for static); TLS from the mkcert wildcard cert; HTTP→HTTPS redirect.
- `proxy.Apply`: marshal + `caddy.Load`, on every registry change.
**Done when:** `cd app && perch up` → `https://app.perch.test` loads, trusted cert, routed correctly; static + process apps both work. **← end of "phase 0"; spine complete.**
**Risks:** Caddy embedded TLS file-loader config shape; dnsmasq already-running on the box.

### M4 — Secrets — **M**
**Goal:** one keystore, injected per app, encrypted at rest, never leaked.
**Builds:** `internal/secrets`.
**Tasks:** age keypair at `~/.perch/age.key`; SOPS-encrypted scope files under `~/.perch/secrets/`; `perch secrets set/ls/rm --scope X` (+ `global`); supervisor resolves an app's scopes + `global` → env at start; **log scrubber** redacts known secret values from captured output; API `GET /v1/secrets` returns names only.
**Done when:** `perch secrets set OPENAI_API_KEY=… --scope openai`; app with `secrets=["openai"]` sees it in `process.env`; value absent from `perch logs` and from any error; file on disk is ciphertext.
**Risks:** log scrubbing completeness (treat as best-effort + bind apps to not echo env).

### M5 — Auth: Google OIDC + access model — **L**
**Goal:** real identity at the edge; per-app authorization; the spoof-proof header contract.
**Builds:** `internal/auth`, `internal/proxy/authz` (custom Caddy handler module).
**Tasks:**
- `doctor` step: documented manual creation of **one** Google OAuth client (redirect `https://auth.perch.dev/oauth2/callback`); store id/secret in the `oauth` secret scope.
- Run **oauth2-proxy** as a supervised subprocess (provider google, `--reverse-proxy`, `--set-xauthrequest`, cookie domain `.perch.dev`, cookie secret from secrets). It does authN + SSO cookie; it is *not* the authZ gate.
- `authz` Caddy module (configured per route by the compiler): forward-auth to oauth2-proxy `/oauth2/auth`; on 401 → redirect `/oauth2/start`; on 200 read verified `X-Auth-Request-Email`; **strip all inbound `X-Perch-*`**, then enforce `access`:
  - `me` → email == owner; `allowlist` → email ∈ `allow`; `service-token` → valid bearer (skip OIDC); `open` → pass; `open_paths` → bypass for matching globs.
  - set `X-Perch-Email/User/Name/Via`.
- **Loopback trust rule:** `reach=private` + `me` skips OIDC (you're the only one who can reach loopback); OIDC engages for tailnet/public. Encode explicitly in the compiler.
- `service-token`: `perch token issue <app>` → opaque token, store **hash** in `tokens`; authz compares `Authorization: Bearer`. `perch token revoke`.
**Done when (security gate):** fresh browser → `me` app on a non-loopback reach redirects to Google, returns authed, app gets `X-Perch-Email`; disallowed email → 403; **sending `X-Perch-Email: owner@…` from the client does not bypass** (stripped); a valid service token authenticates a `curl`; revoked token fails.
**Risks:** oauth2-proxy forward-auth wiring; one oauth2-proxy instance serving multiple cookie domains (`.perch.dev` only for public/tailnet-with-cookie — tailnet uses M6 path instead).

### M6 — Tailnet reach — **M**
**Goal:** apps reachable across your devices, identified by Tailscale.
**Builds:** `internal/proxy` (tailscale listener), `internal/auth` (whois).
**Tasks:** integrate `caddy-tailscale`/`tsnet`; `reach=tailnet` → per-app tsnet node `name.<tailnet>.ts.net` + Tailscale-issued cert; `access=tailnet` → resolve identity via `tailscaled` LocalAPI `whois(remoteAddr)` → set `X-Perch-*` (`Via=tailnet`), no OIDC; `access=me/allowlist` over tailnet still allowed (falls back to OIDC).
**Done when:** `perch publish app --reach tailnet` → reachable over HTTPS from a second tailnet device, identified by Tailscale user; non-tailnet hosts can't reach it.
**Risks:** per-app tsnet node count/limits; cert provisioning latency on first hit.

### M7 — Public reach — **M**
**Goal:** shareable URLs that work anywhere, safe-by-default behind login.
**Builds:** `internal/proxy` (tunnel ingress), CF integration.
**Tasks:** one Cloudflare **named tunnel** (`cloudflared`, supervised) routing `*.perch.dev` → embedded Caddy; manage CF DNS (wildcard, or per-app records via CF API token in `cloudflare` scope); `reach=public` apps get a `name.perch.dev` route; auth per `access` (default `me`). `perch publish` / `perch share --with` flip policy via `PATCH …/policy`.
**Done when:** `perch publish app` → `https://app.perch.dev` reachable off-network, behind Google login, only you; `perch share app --with amy@…` lets Amy in; `perch private app` pulls it back.
**Risks:** CF account/tunnel one-time setup; wildcard-tunnel vs per-app DNS automation (start wildcard).

### M8 — Scaffolding + design kit — **M**
**Goal:** new projects start wired-up and good-looking.
**Builds:** `templates/`, `internal` `new` command path.
**Tasks:** templates (`next`, `vite-react`, `fastapi`, `static`, `go`), each pre-wired: binds `$PORT` on loopback, reads `X-Perch-*`, has a health path, ships a `perch.toml`; a shared **design kit** (Tailwind preset + base layout/components) so output isn't generic; `perch new <name> --template X` copies + substitutes + installs + registers.
**Done when:** `perch new x --template next && cd x && perch up` → a polished, authed app at `https://x.perch.test` with zero manual wiring.
**Risks:** keeping templates current; scope-creep on the design kit (keep minimal).

### M9 — Dashboard & observability — **M**
**Goal:** one screen for the whole lab; the measurement plane.
**Builds:** a dashboard app (dogfooded on perch), access-log pipeline.
**Tasks:** enable Caddy access logs per app → perchd aggregates counts/status/latency; dashboard at `home.perch.test` lists apps (status, URL, reach, access), live logs, request metrics, and **policy toggles** (flip reach/access) via the API. (Option: fold in the existing `perch-dashboard/`.)
**Done when:** dashboard shows all apps with live status/logs and can change a policy without touching the CLI.
**Risks:** none material; keep it reading the same `/v1` API.

### M10 — Polish: lazy start, idle-out, multi-binding, step-up — **L**
**Goal:** scale to a lab of many prototypes; close the advanced policy gaps.
**Builds:** `internal/supervisor` (lazy/idle), `internal/policy` (multi-binding), `internal/auth` (reauth).
**Tasks:**
- **Lazy autostart:** don't run an app until first request; Caddy holds/retries while perchd boots it (spike the holding mechanism); **idle-out** after N min of no traffic.
- **Multi-binding:** one app live at multiple `(reach, name)` simultaneously (e.g. `app.perch.test` *and* `app.perch.dev`); generalize the policy from one reach to a list of bindings.
- **`reauth` step-up:** enforce session-freshness per app (re-prompt when auth age > `reauth`); spike the cleanest oauth2-proxy approach (short-cookie instance vs OIDC `max_age`/`auth_time`).
- Backup/restore of registry + secrets; finish `perch doctor` (verify dns, certs, tunnel, oauth client, age key, tailscale).
**Done when:** many registered apps don't all run; first hit boots within budget; idle apps stop; a sensitive app re-prompts after its window; an app serves on two reaches at once.
**Risks:** lazy-start request-holding in embedded Caddy; step-up semantics — both flagged as spikes below.

---

## Cross-cutting

### Security checklist (gate every milestone that touches the edge)
- [ ] Apps bind `127.0.0.1` only (assert in supervisor; reject `0.0.0.0`).
- [ ] Inbound `X-Perch-*` stripped before injection (spoof test in CI from M5 on).
- [ ] `email_verified` required; authN (oauth2-proxy) separate from authZ (`authz` module).
- [ ] Secrets never in git/logs/errors; ciphertext at rest.
- [ ] `open`/`open_paths` only ever explicit; new app defaults private+me.
- [ ] Service tokens stored hashed; revocable.

### Testing
- **Unit** per package (policy defaulting, detect heuristics, compiler output, authz decisions).
- **Integration:** a tiny fake upstream app + a fake OIDC (or oauth2-proxy in test mode) to assert routing, header injection, the spoof test, allow/deny.
- **E2E:** the spine (M3) and the auth gate (M5) as scripted flows.
- Compiler is the riskiest unit — golden-file its Caddy JSON output.

### Bootstrap / `perch doctor`
Idempotent checks + fixes for: dnsmasq + resolver, mkcert CA + cert, age key, Google OAuth client present, Tailscale up, cloudflared tunnel. Each prints ✅/❌ + the fix command. Anything needing `sudo` or an account action **prompts**, never silent.

### Conventions
Per `AGENTS.md`: small single-purpose packages, wrapped errors with context, structured logs (no secret values), policy schema changes update `README.md` in the same commit.

---

## Open questions / spikes (do before the milestone that needs them)
1. **Embedded Caddy reload** (before M0 ships): confirm `caddy.Run` then `caddy.Load(json, true)` for live reconfig; settle config-as-JSON vs typed structs.
2. **oauth2-proxy as pure forward-auth** (before M5): exact flags for `/oauth2/auth` 202/401 + `--set-xauthrequest` header passthrough under Caddy.
3. **reauth step-up** (before M10): cleanest way to force freshness — dedicated short-cookie oauth2-proxy instance vs OIDC `max_age`.
4. **Tailnet per-app nodes** (before M6): tsnet node limits; one shared node + host routing vs node-per-app.
5. **CF tunnel + DNS automation** (before M7): wildcard `*.perch.dev` tunnel vs per-app CF API records.
6. **Lazy-start request holding** (before M10): how to make Caddy wait for a cold app's first byte.

## Critical path

```
M0 ─ M1 ─ M2 ─ M3(spine) ─┬─ M4(secrets) ─┐
                          │                ├─ M5(auth) ─┬─ M6(tailnet) ─┐
                          └────────────────┘            ├─ M7(public)  ─┤
                                                        └──────────────┴─ M8(scaffold) ─ M9(dashboard) ─ M10(polish)
```
M4 and M5 can overlap once M3 lands (secrets injection is independent of the auth edge). M6/M7 both depend on M5 and can be built in either order. M8–M10 are sequential polish.
