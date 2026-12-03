# 17 — Operator console

Status: draft, 2026-11-03 (SPA-376). The owner decided on 2026-11-03 to build a full browser console in parallel with v0 ("i want both in parallel") and picked visual direction A, "Field Station". The owner decided D1–D4 on the docs PR (PR #146, §9), each as recommended.

Contract prefix: **CON**.

---

**Adopted M25 extension (R119; design/18).** Local browser login/setup/sessions
are M25b and the dedicated password confirmation page is M25c. M25a supplies
foundations only; no local route/provider is usable. The local additions below
are the adopted target. OIDC-only console behaviour remains unchanged; no new
public listener, console-only permission or store dependency is introduced.

## 1. Purpose and scope

### 1.1 What this component does

The console is a website served by `fortd` that does everything the CLI does, for a person signed in with their company login:
- agents and their state, with stop, release and restart;
- approvals, including approve and deny with a fresh human step-up;
- policy validate, diff and apply;
- projects, tool servers, tool secrets (metadata), providers (metadata), principals, roles and bindings;
- ledger query and verify;
- system health, runtime, stats and the escape test.

It adds no new capability to Fort and no new permission. Every action is an existing `fort.v1` RPC, authorised by the same `AuthzLayer` as the CLI (RBAC-003). The person who signed in is the principal.

Three properties carry the design:
1. **The browser never holds a credential that works anywhere else.** fortd keeps every IdP token. The browser holds an opaque session cookie that is valid only on the console listener (CON-002, CON-004).
2. **The ordinary SPA can only begin, inspect or cancel approval decisions.** Completion needs OIDC/Slack step-up or, once M25c lands, the dedicated local confirmation page requiring active same-principal session and a newly verified password for that challenge. No gRPC-web completion operation exists (CON-001, AUTH-017). Browser/password control remains the threat-model limit (design/18 §5).
3. **Nothing leaves the customer's network.** The pages load only from their own origin, with no fonts, CDNs, analytics or error reporting (CON-005, ARC-006).

### 1.2 What it does not do

- **No console-only API.** The browser calls the existing services through gRPC-web. Its own HTTP routes are limited to §2.2, including the adopted design/18 local routes; ordinary API operations remain gRPC-web.
- **No secret values** (owner decision D4). Tool-secret and provider pages show metadata and the exact CLI command to set a value. `PutToolSecret` and `RegisterProvider` stream from the client, which browsers cannot do over gRPC-web.
- **OIDC step-up remains device flow** (D2). R119 adds a separate local-password method only on design/18's dedicated browser page; local proof never satisfies an OIDC-only rule.
- **No sessions on disk** (D9). A fortd restart signs everyone out.
- **No multi-environment switching** in one page. One fortd is one environment; the environment name in the header is `console.environment_name`.
- **No editing of policy files in the browser.** The console reviews and applies a bundle; the policy repo stays the only thing people edit (SPEC §4.3).
- **No hourly decision chart in the first release** (§9 O-1).

### 1.3 Room left for later

- A redirect step-up for issuers with `step_up_freshness = "auth_time"` (D2 option b). The challenge abstraction in `fort-authn::stepup` stays the seam.
- Passkeys or a device signer as a step-up (architecture §I).
- A unary secret-upload RPC (D4 option b).
- A stats RPC with time buckets, for the 24-hour chart (O-1).

---

## 2. Interfaces

### 2.1 Topology

```
browser ──HTTPS (or http://localhost via SSH tunnel)──▶ fortd  console.listen (default 127.0.0.1:7451, enabled by default)
                                                          │
                     ┌────────────────────────────────────┼─────────────────────────────────────────┐
                     │ fort-console                                                                  │
                     │  headers (CSP, …) → route:                                                    │
                     │    /auth/*            sign-in, callback, sign-out, session  (BFF, §3.1–§3.2)  │
                     │    /fort.v1.*/*       origin + CSRF check → session → inject bearer           │
                     │                       → tonic-web (gRPC-web → gRPC) → fort-api router         │
                     │    everything else    embedded static files (SPA)                             │
                     └──────────────────────────────────────────────────────────────────────────────┘
                                                          │ the same tonic router and AuthzLayer as api.listen
```

- `console.listen` is a separate listener (D6). `api.listen` (`:7443`) and the admin socket are unchanged: they never read a `Cookie` header (CON-004).
- The console reuses the API service exactly as `api.listen` serves it: `bins/fortd` builds `fort_api::server::DeadlineLayer::new(api config, probe run timeout, ApiMetrics)` around `fort_api::api_routes(&deps)`, the same deadline layer `serve_api` installs, and hands the result to `fort-console` as a boxed tower service. So `api.request_timeout`, the per-RPC overrides and the `RunProbe` deadline (design/06 §2.6) apply unchanged. The console wraps it in its own layers and serves it on its own listener, with `TcpConnectInfo` set to the browser's peer address. The `AuthzLayer` therefore sees `Transport::Tcp` and a bearer `authorization` header, the same as for the CLI.
- **The bearer is injected by fortd, never sent by the browser.** For a request on a valid session, the console layer removes every client `authorization` header and inserts `authorization: Bearer <the session's token>`, where the token is the one the issuer's `bearer` setting names (`id_token` or `access_token`, design/05 §2.2). `OidcAuthenticator` then verifies it exactly as for the CLI: signature, issuer, audience, expiry, principal enabled (AUTH-012) and groups. **No existing interface of `fort-authn` or `fort-api` changes.** The additions, both additive and in M22a, are one public ID-token check in `fort-authn` if none is public yet (§3.1 step 7), and the console client as an accepted audience when it differs from the issuer's client (§3.1).

### 2.2 HTTP routes on `console.listen`

| Method and path | Auth | What it does |
|---|---|---|
| `GET /auth/login?return=<path>` | none | Starts sign-in (§3.1). `return` must be a same-origin path starting with `/` and not `//`; otherwise it is `/`. |
| `GET /auth/login?method=oidc&return=<path>` | none | With local accounts on (design/18 §6), `/auth/login` is the entry: local only redirects to `/auth/local/login`, both on shows a page offering the two, and `method=oidc` is the sign-in above, unchanged. With local accounts off, `method` is ignored. |
| `GET /auth/callback?code&state` | login cookie | Finishes sign-in (§3.1). |
| `POST /auth/logout` | session + CSRF | Ends the session (§3.2) and clears the cookies. |
| `GET /auth/session` | session | Returns `{principal_display, environment_name, expires_at_ms, idle_expires_at_ms, csrf_token, session_generation}`, or 401. `environment_name` is `console.environment_name` (owner, #153 Q1 (a)). The SPA calls it on load. |
| `POST /fort.v1.<Service>/<Method>` | session + CSRF + origin | gRPC-web (`application/grpc-web+proto`, binary only) to the API router. |
| `GET /assets/<hash>.<ext>` | none | Content-hashed static files, `Cache-Control: public, max-age=31536000, immutable`. |
| `GET /*` (anything else) | none | `index.html` (the SPA shell), `Cache-Control: no-store`. The shell holds no data; it calls `/auth/session` and redirects to `/auth/login` on 401. |

Adopted local routes (design/18 §§2–4; implemented by M25b/c, not M25a):

| Method and path | Required authority / effect |
|---|---|
| `GET /auth/local/login` | Creates a ten-minute pre-auth cookie and CSRF context; no API authority |
| `POST /auth/local/login` | Consumes that context; verifies username/password; temporary exchange issues setup-only authority |
| `GET /auth/local/setup`, `POST /auth/local/setup` | Setup-only ticket/context; permanent-password commit required before normal session |
| `POST /auth/local/password` | Active local session, current password and session CSRF |
| `GET /auth/local/confirm/<challenge-id>` | Active challenger session/current epoch and project `approvals:read` before loading or showing any call details; read-only |
| `POST /auth/local/confirm/<challenge-id>` | Same challenger, current epoch, fresh challenge-bound password and existing decision pipeline; no bearer/session-only completion |

Every local POST checks exact Origin and synchroniser CSRF before body collection,
with bounded content length and no-store response. All local routes refuse unless
auth.local is enabled and its provider is wired; return paths obey existing
same-origin checks. Sign-out reuses `/auth/logout`. The normal SPA never collects
the confirmation password. Challenge URLs are identifiers, not credentials.

Local sessions reuse CON-002 cookie/hash-only storage and idle/max/cap/restart
rules; record principal+epoch without IdP token or transferable bearer. Each
request checks current enabled/Active state and epoch. Authn alone constructs the
opaque verified caller consumed by a separate console API entry into shared
AuthzLayer; the console cannot manufacture it from request fields. The TCP API
and admin socket strip/refuse injected extensions and never read local cookies
or passwords. Epoch changes invalidate every earlier local session/setup/proof;
re-enable cannot revive them. These replace bearer injection only for local
sessions; the OIDC bearer-injection path below remains unchanged.

Any other method on any path is 405. CORS is never enabled: no `Access-Control-Allow-*` header is ever sent, so cross-origin `fetch` with custom headers fails at preflight.

### 2.3 Crate `fort-console`

A new workspace crate, order **3**, which may depend on `fort-core`, `fort-config` and `fort-authn` (architecture §B). It is the only crate that may depend on `tonic-web` and on the asset-embedding crate (`rust-embed`, under `cargo deny`). It never depends on `fort-api` or `fort-store`. `bins/fortd` composes it with the API router.

```rust
// crates/fort-console/src/lib.rs (public surface; module per concern, each ≤ 400 lines)
pub struct ConsoleDeps {
    pub config: ConsoleConfig,                       // fort-config::console (§5)
    pub auth: AuthConfig,                            // fort-config: `[auth]`, whose `oidc.issuers[]` entries (`OidcIssuer`) carry
                                                     // issuer, client_id, bearer, scopes and default (design/05 §2.2); §3.1 selects
                                                     // the issuer, requests its scopes and takes the token its `bearer` names
    pub oidc: OidcSettings,                          // fort-authn: the resolved issuer settings (JWKS, audience, console client)
    pub verifier: Arc<dyn Authenticator>,            // fort-authn: the same chain the API uses (callback check, §3.1 step 6)
    pub ledger: Arc<dyn DurableSink>,                // fort-core: the console_* entries (§6), injected by bins/fortd
    pub clock: Arc<dyn Clock>,                       // fort-core
    pub metrics: Arc<ConsoleMetrics>,
}

/// The API as `api.listen` serves it: `api_routes` inside fort-api's `DeadlineLayer` (built by bins/fortd).
pub type ApiService = tower::util::BoxCloneService<http::Request<tonic::body::Body>, http::Response<tonic::body::Body>, std::convert::Infallible>;
/// Wraps the API service for the browser and adds the console's own routes.
pub fn console_service(deps: ConsoleDeps, api: ApiService) -> Result<ConsoleService, ConsoleError>;
/// Serves it on `listener` until `shutdown` (TLS per §3.9). M22b adds it.
pub async fn serve(svc: ConsoleService, listener: TcpListener, tls: Option<TlsAcceptor>,
                   shutdown: CancellationToken) -> Result<(), ConsoleError>;

pub mod login;     // /auth/login, /auth/callback: PendingLogin store, PKCE, token exchange (§3.1)
pub mod session;   // SessionStore (in memory), SessionId, refresh task, end reasons (§3.2)
pub mod guard;     // origin + CSRF + session → bearer injection layer (§3.3)
pub mod grpcweb;   // tonic-web wrapper; only `application/grpc-web+proto` accepted
pub mod assets;    // embedded `console/dist`, content types, the "console not built" page
pub mod headers;   // CSP and the other security headers (§3.8)
pub mod config;    // validation of ConsoleConfig at start-up (§3.9, CON-006)

#[derive(thiserror::Error, Debug)]
pub enum ConsoleError {
    #[error("console.listen {0} is not loopback and no console TLS certificate is configured")] PlainNotLoopback(SocketAddr),
    #[error("console.public_url invalid: {0}")]                                                 PublicUrl(&'static str),
    #[error("no OIDC issuer configured; the console needs one")]                                NoIssuer,
    #[error("TLS: {0}")]                                                                        Tls(&'static str),
    #[error("I/O: {0}")]                                                                        Io(#[from] std::io::Error),
    #[error("console client secret {0}")]                                                       ClientSecret(String),      // path and reason, never the secret
    #[error("console IdP client: {0}")]                                                         Idp(&'static str),         // the HTTP client can't be built
    #[error("console configuration: {0}")]                                                      ConfigInvalid(&'static str), // [auth] and the OIDC settings disagree
}

/// Sets the selected issuer's `console_client_id` (§3.1); fortd calls it before building the authenticator.
pub fn console_audience(console: &ConsoleConfig, auth: &AuthConfig, settings: &mut OidcSettings);
```

`ConsoleMetrics` (Prometheus, on the existing `127.0.0.1:7449`, listed only while `console.enabled`): `fort_console_sessions` (gauge), `fort_console_logins_total{result}` (includes `login_rate_limited`), `fort_console_rejected_total{reason}` (reasons: `origin`, `csrf`, `no_session`, `expired`, `content_type`), `fort_console_ledger_failures_total` (best-effort console ledger writes that failed).

### 2.4 Screens and the RPCs behind them

Every screen calls only the RPCs listed. The permission column is the RPC's own (design/06 §2). The SPA hides an action when `WhoAmI.effective_permissions` lacks it, but that is cosmetic: the server always decides (CON-009).

| Screen | Reads | Actions (permission) |
|---|---|---|
| Overview | `GetStats`, `GetRuntimeInfo`, `GetActiveBundle`, `ListApprovals(PENDING)`, `WatchAgents`, `ListStreams` | open approval; stop (below) |
| Agents | `WatchAgents`, `ListProjects` | — |
| Agent detail | `GetAgent`, `ExplainAgent` (agent card), `QueryLedger(agent_id, DESC, page 20)` | `RestartAgent` RECREATE or IN_PLACE (`agents:restart`); `StopAgent` (`agents:stop`); `ReleaseAgent` (`system:admin`) |
| Approvals | `WatchApprovals`, `GetApproval`, `ListProjects` (project names) | `BeginDecision` → `GetChallenge` / `CancelChallenge` (`approvals:decide`) (§3.4) |
| Policy | `GetActiveBundle`, `GetRule` | `ValidateBundle`, `DiffBundle` (`policy:read`); `ApplyBundle` (`policy:apply`) (§3.6) |
| Ledger | `ListStreams`, `QueryLedger`, `GetCheckpoint`; `ListAgents` only to name agent streams (raw ids without `agents:read`; coordinator, PR #182) | `VerifyRange` (`ledger:read`); export is CLI-only in the first release (a streamed download, §9 O-3) |
| Tools | `ListToolServers`, `GetToolServer`, `ListToolSecrets`, `ListProjects` (names, and the project whose secrets to list) | `RestartTool` (`tools:manage`); `GetToolLogs` (`tools:manage`, server stream) |
| Projects | `ListProjects`, `GetProject` | — |
| Providers | `ListProviders`, `GetProvider`, `ListProjects` (names) | `DeleteProvider` (`providers:manage`) |
| Access | `WhoAmI`, `ListPrincipals`, `ListRoles`, `ListRoleBindings`, `ListTokens` | `PutRole`, `DeleteRole`, `BindRole`, `UnbindRole` (`roles:manage`); `CreateServiceAccount`, `DeleteServiceAccount`, `IssueToken`, `RevokeToken`, `DisablePrincipal`, `EnablePrincipal` (`identities:manage`) |
| System | `Health`, `GetRuntimeInfo`, `GetStats` | `RunProbe` (`system:admin`) |
| Stop switch (every page) | — | `StopAgent`, `StopAll` (`agents:stop`, global for all); `ReleaseAll` (`system:admin`) (§3.5) |

The Tools log panel defaults to ordinary live logs. A separate failed-startup selection
uses the existing finite confirmed capture; missing confirmation is unavailable, never
a fallback to live output. Both views require `tools:manage` and render text only.

`IssueToken` returns the new token once (AUTH-002, API-002). The console shows it once in a dialog with a copy button, never stores it, and drops it from memory when the dialog closes.

`LinkSlackUser` and `UnlinkSlackUser` stay CLI-only: linking needs a code from Slack, and the CLI flow already handles it (design/05 §2.9).

### 2.5 Front end (`console/`)

```
console/
  package.json, pnpm-lock.yaml        exact versions; "packageManager": "pnpm@<pinned>"
  .npmrc                              ignore-scripts=true, engine-strict=true
  tsconfig.json                       strict, noUncheckedIndexedAccess, exactOptionalPropertyTypes
  vite.config.ts                      output console/dist, content-hashed assets, no inline scripts/styles
  eslint.config.js, knip.json, vitest.config.ts, playwright.config.ts
  buf.gen.yaml                        generates src/gen/ from ../proto/fort/v1 (protoc-gen-es, connect-es)
  src/
    gen/                              generated, not edited (excluded from size counts)
    api/                              transport (gRPC-web, CSRF header, session refresh, error mapping)
    design/                           tokens and components of direction A (§2.6)
    shell/                            sidebar, top bar, stop button, sign-in redirect, session-expiry banner
    pages/<screen>/                   one folder per §2.4 screen
    policy/canonical.ts               canonical bundle packer (§3.6)
  tests/                              vitest unit tests; e2e/ for Playwright (M22j)
```

**Toolchain (D8).**
- Stack: TypeScript strict, React 19, Vite, `@bufbuild/protobuf` with `@connectrpc/connect-web` (gRPC-web transport). All are Apache-2.0 or MIT.
- Package management: pnpm with a committed lockfile, exact versions and no install scripts. Node and pnpm versions are pinned in `package.json` and in `xtask`.
- Checks: `cargo xtask console check` runs `tsc --noEmit`, eslint, knip (as build-plan M01k planned), vitest, the licence allowlist (the npm equivalent of `deny.toml`) and `pnpm audit --prod` (advisories at high or above fail).
- Build: `cargo xtask console build` writes `console/dist`, which `fort-console` embeds at compile time. When `console/dist` is missing, fortd builds anyway and the console serves a one-line "console not built" page. Rust-only contributors never need node. Release builds (M20a) run `xtask console build` first.

**Third-party code budget.** Runtime dependencies are limited to the six packages above plus a router (`react-router`). Any further runtime dependency is a planned change in its card's plan.

### 2.6 Visual reference

The picked direction is **A, "Field Station"**: warm off-white paper, forest-green brand, serif page titles, monospace for ids and hashes, and allow/ask/deny as green, amber and red dots and pills. Navigation is a fixed left sidebar. The stop switch is a red-outlined "Stop…" button set apart at the top right of every page. Reference screens:

| Screen | File |
|---|---|
| Overview | [`mocks/console/overview.png`](mocks/console/overview.png) |
| Agent detail | [`mocks/console/agent.png`](mocks/console/agent.png) |
| Approvals | [`mocks/console/approvals.png`](mocks/console/approvals.png) |
| Step-up (waiting) | [`mocks/console/stepup.png`](mocks/console/stepup.png) |
| Policy diff and apply | [`mocks/console/policy.png`](mocks/console/policy.png) |
| Stop all | [`mocks/console/stop.png`](mocks/console/stop.png) |

The mocks fix layout, tokens and copy tone, not data. Where a mock shows something this doc rules out (the hourly chart, O-1), the doc wins. The tokens:

```
--bg: oklch(98% 0.006 125)        --bg-deep: oklch(95.6% 0.012 130)   --card: oklch(99.5% 0.003 125)
--fg: oklch(24% 0.02 155)         --muted-fg: oklch(46% 0.02 155)     --border: oklch(35% 0.03 155 / 0.16)
--brand: oklch(43% 0.08 155)      --brand-strong: oklch(38% 0.08 155)
--allow: oklch(52% 0.12 150)      --ask: oklch(60% 0.14 70)           --deny: oklch(53% 0.18 28)
--serif: "Iowan Old Style", Palatino, Charter, Georgia, serif   (system fonts only: no web fonts, CON-005)
--sans:  ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif
--mono:  ui-monospace, "SF Mono", Menlo, Consolas, monospace
```

The console is light only (owner, 2026-11-23): it has no dark theme and stays light when the visitor's system is set to dark (`color-scheme: light`). Text contrast meets WCAG 2.2 AA.

---

## 3. Behaviour

### 3.1 Sign-in: authorization code with PKCE (D1)

The console uses an issuer from `auth.oidc.issuers` (design/05 §2.2): `console.oidc.issuer`, or the default issuer when that is empty. The IdP client is `console.oidc.client_id`, which defaults to the issuer's own `client_id`. There are two setups:
- **Same client** (Keycloak, the default, and IdPs whose one public client allows both grants): that client must also allow the authorization-code grant with PKCE and the redirect URI `<console.public_url>/auth/callback`. Nothing else changes.
- **Separate web client** (Google, which requires a "Web application" client with registered redirects next to the "TVs and Limited Input devices" client of the device flow, M0 L-K1): set `console.oidc.client_id`, and `console.oidc.client_secret_file` when the IdP requires a secret for a web client (Google does). The secret file is read at start-up (0600, owner root or fort, else a start-up error), sent only to the token endpoint, and never logged.

  For the session bearer to pass the API's authenticator, the issuer's settings also accept that client as an audience. M22a adds `IssuerSettings.console_client_id: Option<String>`, filled from `console.oidc.client_id` only when it differs and the console is enabled. `check_audience` then also accepts a token whose `aud` is exactly the single value `console_client_id`, as Google's ID tokens are. A multi-audience token still needs `azp == client_id` (AUTH-005, unchanged), so a multi-audience token of the console client is rejected. An IdP that issues those for its web client is not supported with a separate client; use the same-client setup. This is an additive change to `fort-authn` (design/05 §3.1 step 5). Every other check is unchanged.

`fort doctor` prints the redirect URI to register.

```text
GET /auth/login?return=/approvals
 0. Rate limit: at most `console.login_rate_limit` (60) requests a minute from one peer address (an IPv6 peer counts by its /64).
    Every request counts, because each one stores state. Over the limit: 429 `login_rate_limited` with `Retry-After`, before anything else happens;
    no pending login is stored and the IdP is not called. One peer at the limit can hold at most 60 × 10 min = 600 pending logins, fewer than the 1,000 the book keeps.
 1. Discover the issuer (cached, design/05 §3.1).
 2. state    = 32 random bytes, base64url.  nonce = 32 random bytes, base64url.
    verifier = 32 random bytes, base64url (RFC 7636, 43 chars); challenge = BASE64URL(SHA-256(verifier)).
 3. Store PendingLogin { state_sha256, nonce, verifier, return_path, created_at } in memory, keyed by SHA-256(state).
    At most console.max_pending_logins (1,000) pending; when full, the oldest is evicted. TTL 10 min (CON-007).
 4. Set the cookie __Host-fort_login = state; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600.
    (Lax so that the IdP's top-level redirect back carries it. It is single use and is not the session.)
 5. 302 to authorization_endpoint ? response_type=code & client_id & redirect_uri & scope (issuer scopes, always openid)
        & state & nonce & code_challenge & code_challenge_method=S256

GET /auth/callback?code=…&state=…
 1. The query state must equal the __Host-fort_login cookie (constant-time); else 400 login_state_mismatch.
 2. Take and delete PendingLogin by SHA-256(state). Missing or older than 10 min → 400 login_expired. Single use.
 3. An `error` query parameter (e.g. access_denied) → 400 login_refused, shown as "Sign-in was cancelled".
 4. POST token_endpoint: grant_type=authorization_code, code, redirect_uri, client_id (the console client), code_verifier,
    and client_secret when console.oidc.client_secret_file is set.
    Timeout console.oidc.http_timeout (10 s). Failure → 502 idp_unavailable. No retry.
 5. Take the token the issuer's `bearer` setting names (id_token or access_token), plus the id_token and any refresh_token.
 6. Verify the bearer through the API's own Authenticator (RequestCredentials::Bearer with the browser's peer):
    signature, iss, aud, exp, principal enabled, groups (design/05 §3.2–§3.3). Any error → 403 login_rejected.
 7. Verify the id_token itself as an ID token: signature against the issuer's JWKS, iss, exp, and aud = the console
    client (console.oidc.client_id). This is the same audience adjustment the step-up makes (`fort-authn::stepup`, design/03 §3.6),
    because the issuer's configured `audience` may name the API rather than the client when bearer = access_token. Its sub must equal
    the bearer's principal, and its nonce must equal PendingLogin.nonce. Any mismatch → 403 login_rejected.
 8. Create the session (§3.2). Set __Host-fort_session; clear __Host-fort_login.
    Record ledger entry `console_login` on the system stream (principal, issuer, session id prefix, peer IP; no tokens).
 9. 303 to return_path.
```

A failure at any step creates no session and writes `fort_console_logins_total{result=<reason>}`. The browser sees a plain error page with a "Try again" link to `/auth/login`. No IdP error text is echoed back, because it may carry attacker-chosen content.

### 3.2 Sessions (D9)

```rust
struct Session {
    id_sha256: [u8; 32],             // the cookie value is never stored (CON-002)
    session_generation: [u8; 32],    // independent UI equality metadata, hex64 on the wire
    principal: PrincipalId,
    display: String,                 // from the verified token
    issuer: IssuerName,
    bearer: Zeroizing<String>,       // the token injected on each API call
    id_token: Zeroizing<String>,
    refresh_token: Option<Zeroizing<String>>,
    bearer_expires_at: TimestampMs,
    csrf: [u8; 32],                  // sent to the SPA by GET /auth/session, compared on every call
    created_at: TimestampMs,
    last_seen_at: TimestampMs,
}
```

- **The cookie** is `__Host-fort_session=<32 random bytes, base64url>; HttpOnly; Secure; SameSite=Strict; Path=/`. It has no `Max-Age` (a browser-session cookie).
- **Supported browsers.** In HTTPS mode, current Chrome, Edge, Firefox and Safari. In loopback HTTP mode (the SSH tunnel), Chrome, Edge and Firefox only: they accept `Secure` cookies from `http://localhost` and `http://127.0.0.1`, and Safari does not (WebKit bug 232088), so its login cookie would be dropped and every callback would fail with `login_state_mismatch`. The cookies are never weakened to make Safari work. `/auth/login` on a plain-HTTP origin answers Safari's user agent with a page that says to use the HTTPS mode or another browser. M22j runs the sign-in flow in Chromium and Firefox in loopback mode, and in WebKit in HTTPS mode.
- **Lifetime** (CON-008): the session ends at the first of
  - `POST /auth/logout`;
  - `console.session_idle` (30 min) without an API call;
  - `console.session_max` (12 h) after creation;
  - a failed refresh;
  - an API call whose injected bearer the `Authenticator` rejects (e.g. a disabled principal, AUTH-012);
  - fortd restart.

  An ended session is deleted at once. Its cookie then gets 401 `session_ended` and the SPA goes to `/auth/login`.
- **Refresh.** When `bearer_expires_at − now < 120 s` and a refresh token exists, the next API call first refreshes (single flight per session, `refresh_token` grant, same timeout). If there is no refresh token or the refresh fails, the session ends. A refreshed session never outlives `session_max`.
- **Idle vs. watches.** An open `Watch*` stream doesn't keep a session alive. Every response body the guard forwards is tied to the session's cancellation token, so ending a session ends its open streams at once (`UNAVAILABLE`, `session_ended`).
- **UI entry generation.** After verified sign-in, draw 32 independent random bytes once per entry, represented as lowercase hex64 `session_generation`. It is noncredential equality metadata, never derived from a cookie, token, hash, CSRF value, principal or display name. Refresh keeps it; every new entry (including the same principal) changes it. Generation failure refuses creation before any entry or session cookie is issued.
- **Randomness.** UI entry generations, session ids, CSRF tokens, `state`, `nonce` and PKCE verifiers come from the operating system's CSPRNG (`getrandom`); the module takes an injectable source only in tests.
- **Capacity.** `console.max_sessions` (1,000). At capacity a new sign-in ends the session with the oldest `last_seen_at`.
- **Per-principal cap.** `console.max_sessions_per_principal` (5; at most `max_sessions`). A principal who signs in beyond their cap ends **their own** session with the oldest `last_seen_at` (`console_logout`, reason `evicted`), before the capacity rule runs, so one person scripting sign-ins cannot end anyone else's session. A sign-in from a browser that still holds a session replaces that session first and uses no extra slot. With the cap, filling the store takes `max_sessions ÷ max_sessions_per_principal` principals.
- **Sign-out** deletes the session and clears the cookie. It does not revoke the IdP session (no RP-initiated logout in the first release).

### 3.3 The request path for API calls

For `POST /fort.v1.<Service>/<Method>`, in order, each step failing closed with no further work (CON-003, CON-004):

```text
1. content-type must be application/grpc-web+proto (or …+proto; with a charset) → else 415 (no text mode, no JSON).
2. Origin header must be present and equal console.public_origin exactly → else 403 origin. Refusals at steps 1–5
   are counted (fort_console_rejected_total) and logged at info at most once a minute per reason; they are not ledgered,
   because no principal has been established. Requests that reach the API router are ledgered by it as usual.
3. Cookie __Host-fort_session → SHA-256 → session lookup; missing or ended → 401 no_session.
4. x-fort-csrf header must equal the session's csrf (constant-time) → else 403 csrf.
5. Idle and max checks; refresh if due (§3.2) → else 401 expired.
6. Remove every client `authorization`, `cookie`, `x-fort-csrf` and `x-fort-session-generation` header; insert authorization: Bearer <session.bearer>.
7. tonic-web translates gRPC-web → gRPC; the ApiService (DeadlineLayer, then the fort-api router with AuthzLayer and
   size limits) handles the call with TcpConnectInfo = the browser's peer.
8. Errors from the API pass through as gRPC status in the gRPC-web trailers, with the same ErrorDetail (API-005).
```

Admitted gRPC-web responses carry response-only `x-fort-session-generation` from the exact admitted entry, overwriting any inner-service value (including on HTTP-200 gRPC errors). Preadmission refusals and converted 401s carry no generation. No generation request header is required; Origin, CSRF and API authorization remain mandatory.

Step 6 means a client-sent bearer never reaches the API on this listener: the console listener authenticates sessions only (CON-004). Steps 2–5 run before the request body is read. Request size limits are the API's (API-009), enforced by the router.

### 3.4 Approvals and step-up (D2)

For OIDC, the console is a client like the CLI and operator MCP server: it begins the device-flow decision and observes completion (CON-001, mirroring OPM-001). M25c local confirmation instead uses the dedicated server page of design/18 §4; the ordinary SPA still cannot complete a decision.

1. The approval view shows the server-rendered `Approval`:
   - the fixed `arguments_notice` above `arguments_json`, which is rendered as text in a code block (CON-010, APR-008);
   - `grant_hash_prefix`, rule ids, `reason_code`, expiry (a countdown from `expires_time`), `oidc_only`, `widen_allowed`, and the previous `decisions[]`.
   - For a two-person approval (`required_approvals` > 1, design/03 §3.15; card M22k): the progress "1 of 2 approvals", each recorded approver with their name, channel and time, and "needs 1 more approver". The count is `approvals_counted`; a voided approve is shown as "no longer counts" with its reason. Once an approve is recorded, the scope picker offers only that approve's scope (check 11). A person who already decided sees "You already decided this approval" instead of the decision buttons; the server enforces both (APR-021, APR-023). The list view shows the same "1 of 2" badge (APR-025).

   "You can't approve a request you caused" is shown as a fixed line. The server enforces it (APR-003).
2. The person picks a decision (approve or deny), a scope (once, or the rest of this run when `widen_allowed`) and an optional comment (≤ 512 chars). The console calls `BeginDecision`.
3. The console shows the returned `binding_summary` verbatim. It opens `verification_uri_complete` with `window.open(url, "_blank", "noopener,noreferrer")`. That field is optional, and some IdPs omit it (Google, M0 L-K4); then it opens `verification_uri` instead and asks the person to type the `user_code`, which it shows prominently. It always shows `user_code`, so the person can compare it on the IdP page. If the pop-up is blocked, it shows the link and the code instead. The `https:` check of §3.8 applies to whichever URL is used.
4. The console long-polls `GetChallenge(wait = 25 s)` until the state is `COMPLETED`, `FAILED` or `CANCELLED`, then shows the outcome. "Cancel" calls `CancelChallenge`. On `FAILED` it shows the `failure` code with design/03's operator guidance text.
5. fortd alone holds the device code and applies the decision when the IdP returns tokens (APR-001, APR-012). Nothing the console sends can complete it.
6. Slack decisions arrive through `WatchApprovals` like any other change.

The mock's copy "Fort applies the decision only after you sign in again" is replaced by: "Confirm this decision at Acme SSO. Fort applies it only after you confirm there — an assistant or script can't finish this step." This is accurate for both freshness modes (design/03 §3.6).

### 3.5 Stop, release and restart

- The stop button on every page opens a dialog with two choices: "Stop all agents" (`StopAll`) and, on an agent page, "Stop only <project>/<agent>" (`StopAgent`).
  - The dialog shows the consequences from data it already holds: the number of agents and pending approvals, and STP-001/STP-003 in plain words. It also shows a reason field, which is required in the console although the API allows empty (stored in the ledger).
  - Confirming "Stop all" needs the person to type `stop all`. This guards against mistakes; it is not a security control.
- Each call carries a fresh UUIDv4 `request_id` (API-007). A retried click reuses the same id, so a double submit stops once.
- Release (`ReleaseAgent`, `ReleaseAll`) works the same way, with its own dialog and a reason field. Restart (`RestartAgent` with mode `RECREATE` or `IN_PLACE`) has a confirmation dialog without a reason field, because `RestartAgentRequest` carries none.
- The stop button stays visible and active while any modal is open. The dialog has no "are you sure" second step beyond the typed confirmation.

### 3.6 Policy validate, diff and apply

The API accepts only canonical bundle bytes, and the server re-canonicalises and refuses anything else with `bundle_not_canonical` (design/01 §2.3). The console offers two sources:
1. **A folder** picked with the browser's directory picker. `policy/canonical.ts` packs it exactly as design/01 §2.3 `canonical_bundle` does:
   - the file selection of design/01 §2.1;
   - UTF-8 normalisation;
   - sort order;
   - the ustar header fields byte for byte.

   It is tested against design/01's canonicalisation vectors (shared fixture files under `crates/fort-warden-policy/tests/vectors/`, read by the vitest suite). A packing bug can only produce a rejected bundle, never a different applied one, because the server checks byte-identity.
2. **A `.tar` file** produced by `fort policy show --source` or the canonical packer. It is sent as is.

Then:
- **Validate:** `ValidateBundle`, with diagnostics listed by file and line.
- **Diff:** `DiffBundle`, with the change table and `RuntimeEffect` pills. The rule diff (file-level +/- lines) compares the candidate's files with `GetActiveBundle(include_source)`.
- **Apply:** the button names the candidate hash ("Apply bundle 7b20e4d1a9c3"). It sends `ApplyBundle` with a fresh `request_id` and `expected_active_bundle_hash` = the active hash the diff was made against, so a concurrent apply gives `BUNDLE_CONFLICT` instead of a silent overwrite. Apply needs `policy:apply` (RBAC-005 deferred checks, design/05 §3.7).
- **Removing a project** needs a second step (API-012). Apply is first sent with `allow_removals = false`. If the apply would remove projects, Fort refuses with `project_removal_not_confirmed` and lists every one in `field_violations` (`projects/<name>`, "removes N agents"). The page shows that list, not the change table, which is capped and can omit a removal, and asks the user to type each project's name. Only then does it send the same apply (same `request_id` and expected hash) with `allow_removals = true`.

### 3.7 Ledger

- **Query:** `QueryLedger` with stream, kind, time, agent, approval and reason-code filters, newest first, 100 per page. Bodies are never requested (`include_body = false`); the console shows `body_sha256` and the summary fields.
- **Verify:** `VerifyRange` for one stream, or for every readable stream in turn. It shows the report (OK, findings, gaps) and the checkpoint it was verified against.
- **Export:** the console shows the exact `fort ledger export` command. Offline verification on an auditor's laptop stays the CLI's job (design/04 §2.11).

### 3.8 Rendering and browser hardening

- **Untrusted text** (CON-010) is rendered only as React text nodes: tool arguments, comments, stop reasons, display names, rule descriptions, diagnostics, ledger summary strings and any other string from the API. It is never HTML, Markdown, a URL attribute or a `title` that the browser might format. `dangerouslySetInnerHTML` is banned by an eslint rule. For OIDC, the only URL the console opens is the step-up verification URL (`verification_uri_complete`, or `verification_uri` when that is absent, §3.4), and only when it is an absolute `https:` URL. This URL is server truth: fortd received it from the configured IdP's device-authorization endpoint, and no agent or API caller can set it. The console doesn't match it against the issuer's origin, because IdPs put the device page on another host (Google: `www.google.com/device`). Any other value is shown as text and not opened. Once M25c lands, a local challenge instead opens only the server-provided same-origin dedicated confirmation path of design/18 §4; it never treats agent/API display text as a URL.
- **Headers** on every response (CON-005):
  ```
  Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:;
                           font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none';
                           form-action 'self'
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Cross-Origin-Opener-Policy: same-origin
  Cross-Origin-Resource-Policy: same-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=(), usb=(), payment=()
  Strict-Transport-Security: max-age=31536000   (only when serving TLS)
  ```
  `form-action 'self'` still lets `/auth/login` redirect to the IdP, because that is a top-level navigation.
- **Browser storage.** Nothing sensitive goes in `localStorage`, `sessionStorage` or IndexedDB. Only the theme and table preferences are stored there.
- **No outside origins.** The build check scans `console/dist` and fails on any absolute URL other than those listed in `console/urls.allow` (documentation links only). It also fails on any `<script>` without `src`, and on any inline style attribute in `index.html`.

### 3.9 Start-up, TLS and shutdown

- The console starts only when `console.enabled = true`. Config validation (design/06 §3.2 step 1) fails with exit 78 when any of these holds:
  - `console.listen` is not loopback and `console.tls_cert`/`console.tls_key` are unset (CON-006);
  - `console.public_url` is not an absolute `https://` URL, or an `http://localhost[:port]` / `http://127.0.0.1[:port]` URL when the listener is loopback without TLS;
  - no OIDC issuer is configured;
  - the selected issuer doesn't exist.
- **TLS:** rustls with the operator's certificate chain and key, h2 and http/1.1. Fort's own CA is never used for the console. A browser can't pin it (AUTH-003 is CLI-only), so on a loopback bind the console serves plain HTTP behind an SSH tunnel instead (D7).
- **Forbidden destinations:** when the console is enabled, `console.listen`'s address joins `ForbiddenDestinations.implicit` with the other fortd listeners (`fort-toolhost::forbidden::listener_addrs`). No agent, provider or tool-server endpoint may reach it (PRV-010). The escape test probes the console's actual port as one of Fort's own ports: design/16 §3.2's probe port list gains `console.listen`'s port when the console is enabled (TRU-003).
- **Composition:** `bins/fortd/src/wiring/console.rs` builds `ConsoleDeps` and spawns the `console_server` task in the `ingress` cancellation group after the API is bound (design/06 §3.1–§3.2). A bind failure is a start-up error, like the API's.
- **Shutdown:** the listener stops accepting connections, open gRPC-web streams end with `UNAVAILABLE`, and the in-memory sessions are dropped.
- **`fort doctor`** reports the console's state: disabled, serving, or misconfigured, with the reason (design/11 §3.6, a new check row).

---

## 4. Failure modes

| Failure | Behaviour |
|---|---|
| IdP down at sign-in | 502 `idp_unavailable`; no session; existing sessions keep working until their bearer expires and refresh fails |
| IdP down at refresh | session ends; the person signs in again when the IdP is back |
| JWKS rotation | handled by `OidcAuthenticator` (design/05 §3.1); unchanged |
| Principal disabled | the next API call's injected bearer is rejected (AUTH-012) → session ends at once |
| Missing or wrong Origin | 403, counted and logged (rate-limited), not ledgered (§3.3) |
| Ledger unavailable at sign-in | no session; 503 `ledger_unavailable` (a sign-in that can't be recorded doesn't happen, §6) |
| Missing or wrong CSRF token | 403; reload `/auth/session` once; retry once only for the same generation and a changed CSRF token. Replacement, invalid metadata or persistent 403 shows "Your session changed; reload" |
| Cookie for an unknown session (restart, eviction) | 401 `session_ended` → sign-in |
| `console/dist` missing at build | console serves the "console not built" page on `/`; `/auth/*` and gRPC-web still work; `doctor` warns |
| TLS files unreadable | start-up error (exit 78), the console never serves plain HTTP on a non-loopback address |
| Pop-up blocked during step-up | link and code shown inline; the challenge keeps running |
| Step-up challenge fails (`stale_auth`, expired, agent stopped …) | the outcome and design/03's guidance text are shown; the approval stays pending if it is still pending |
| `BUNDLE_CONFLICT` on apply | "Someone applied a different bundle meanwhile"; the diff reloads against the new active bundle |
| `bundle_not_canonical` | "This folder could not be packed like `fort` packs it"; shows the CLI command `fort apply <dir>` as the fallback |
| `STEP_UP_REQUIRED` on apply (O1, API-013) | "This apply widens what agents may do and needs a sign-in step-up. Run: `fort apply <dir>`"; the console has no step-up flow of its own for an apply in v0 |
| Session store full | oldest-idle session ends (§3.2); logged at `info` with the count only |
| Memory pressure | sessions and pending logins are bounded (1,000 each); each session holds at most ~16 KiB of tokens |

The SPA validates authenticated session JSON and admitted response generation before adopting data. Missing or malformed generation fails closed. On discovery of any new entry, synchronously invalidate the old terminal lifetime, abort/fence its clients, reads, streams, actions and callbacks, and remove the old App and portals with their caches, selections and dialogs. Show only the session-free changed/reload surface; never adopt the replacement in that document. Reload uses the existing full URL without a redirect or path/query/fragment wipe. A fresh document may browse that retained target with newly authenticated reads, but inherits no old cache, action, request ID, dialog or watch token. Same-entry refresh retains clients and local state. Focus/visibility rechecks discover replacement; this is not an instant cross-tab notification guarantee.

## 5. Configuration

New `[console]` section of `/etc/fort/fortd.toml` (owned by this doc; type in `fort-config::console`):

The owner changed the default on2026-11-12 (SPA-515), continuing the original onboarding objective. Fresh installations with OIDC start the loopback console unless explicitly disabled. Missing OIDC still refuses before installation mutation; sign-in/session/RBAC and non-loopback TLS rules are unchanged. `fort up --no-console` persists off; `--console` re-enables. **Legacy exception:** an older absent/disabled recorded console stays off because its prior intent is ambiguous; enable it once explicitly. Design/11 describes the optional durable record marker. The historical D3 decision below is preserved; its default choice is superseded by [the owner's `Decision:` on PR #324](https://github.com/spawningpool/fort/pull/324#issuecomment-6891668860), with the legacy-record compatibility rule in [coordinator decision 6832930100](https://github.com/spawningpool/fort/pull/324#issuecomment-6832930100).

| Key | Type | Default | Validation |
|---|---|---|---|
| `console.enabled` | bool | `true` | explicit false disables the listener |
| `console.listen` | socket addr | `127.0.0.1:7451` | must differ from every other fortd listener |
| `console.public_url` | URL | `http://127.0.0.1:7451` | absolute; scheme `https`, or `http` only with host `localhost`/`127.0.0.1` on a loopback listener without TLS; no path, query or fragment. Its origin is `console.public_origin` |
| `console.tls_cert`, `console.tls_key` | path | unset | both or neither; required for a non-loopback `listen` (CON-006) |
| `console.environment_name` | string | the host name | ≤ 64 chars, shown in the header |
| `console.oidc.issuer` | issuer name | the default issuer | must name an `auth.oidc.issuers[]` entry |
| `console.oidc.client_id` | string | the issuer's `client_id` | non-empty |
| `console.oidc.client_secret_file` | path | unset | readable, mode 0600, owner root or fort; only with a separate client |
| `console.oidc.http_timeout` | duration | `10s` | 1–30 s |
| `console.session_idle` | duration | `30m` | 5 min – 2 h |
| `console.session_max` | duration | `12h` | 1 h – 24 h, ≥ `session_idle` |
| `console.max_sessions` | u32 | `1000` | 10 – 10,000 |
| `console.max_sessions_per_principal` | u32 | `5` | 1 – 1,000, at most `console.max_sessions` |
| `console.max_pending_logins` | u32 | `1000` | 10 – 10,000 |
| `console.login_rate_limit` | u32 | `60` | 5 – 1,000 requests a minute per peer address; raise it behind a reverse proxy, where every client has the proxy's address |

The redirect URI the operator registers at the IdP is `<console.public_url>/auth/callback`. `fort doctor` prints it.

## 6. Storage

None. Sessions and pending logins live only in fortd's memory (D9). No table, no migration. The ledger gains three `system`-stream entry kinds (design/04 §2.3 catalogue): `console_login {principal, issuer, session: <first 8 hex of id_sha256>, peer_ip}`, `console_logout {principal, session, reason: logout|idle|max|refresh_failed|rejected|evicted}` and `console_listener {state: started|stopped, listen, tls: bool}`. They carry no tokens, cookies or codes. Their actor is System; the principal is in the payload.

They are written through the injected `DurableSink` (`record_durable`, timeout `console.oidc.http_timeout`), with these failure rules (fail closed):
- `console_login` is committed before the session cookie is set. If it fails, no session is created and the callback answers 503 `ledger_unavailable`.
- A local-password sign-in (design/18 §3) records `console_local_login {principal, credential_epoch, session_ref, peer_ip}` instead, under the same rule; `session_ref` is the opaque local session id, and that session's `console_logout` carries the same value.
- `console_listener {started}` is committed before the listener accepts connections. If it fails, the console listener is not started, which is a start-up error.
- `console_logout` and `console_listener {stopped}` are best effort. Ending a session or stopping the listener never waits on the ledger, and never fails because of it. A failed write is counted (`fort_console_ledger_failures_total`) and logged at `warn`.

## 7. Test vectors and acceptance tests

| Id | Input | Expected | Contract |
|---|---|---|---|
| C-01 | `GET /auth/login`; callback with matching state, valid code, fake IdP returns a valid token with the echoed nonce | session created; `__Host-fort_session` with HttpOnly, Secure, SameSite=Strict, Path=/; no token in any response body or header | CON-002, CON-007 |
| C-02 | callback whose `state` differs from the login cookie | 400 `login_state_mismatch`; no session | CON-007 |
| C-03 | callback replayed with the same state | second one 400 `login_expired` | CON-007 |
| C-04 | callback 601 s after login | 400 `login_expired` | CON-007 |
| C-05 | token with a different nonce | 403 `login_rejected` | CON-007 |
| C-06 | API call with session, right Origin, missing `x-fort-csrf` | 403 `csrf`; the API router is never reached (counter) | CON-003 |
| C-07 | API call with session and CSRF, `Origin: https://evil.example` | 403 `origin` | CON-003 |
| C-08 | API call with a client `authorization: Bearer <valid CLI token>` and no session | 401 `no_session` (the header is never used) | CON-004 |
| C-09 | request to `api.listen` with only a valid console cookie | `UNAUTHENTICATED` | CON-004 |
| C-10 | session principal without `approvals:decide` calls `BeginDecision` | `PERMISSION_DENIED`, the same `ErrorDetail` as over `:7443` | CON-009 |
| C-11 | route table of `console.listen` | exactly §2.2; snapshot | CON-001 |
| C-12 | full step-up from the console with the fake IdP: `BeginDecision`, complete the device code, `GetChallenge` | `COMPLETED`; decision recorded `via=oidc`; no console route completed it | CON-001 |
| C-13 | every response (HTML, asset, auth, gRPC-web, error) | exact §3.8 header set | CON-005 |
| C-14 | `console/dist` scan | no absolute URL outside the allowlist, no inline script | CON-005 |
| C-15 | config: `listen = 0.0.0.0:7451`, no TLS | exit 78, `PlainNotLoopback` | CON-006 |
| C-16 | idle 30 min + 1 s, then a call | 401 `expired`; `console_logout{reason: idle}` | CON-008 |
| C-17 | principal disabled mid-session | next call 401; session gone | CON-008 |
| C-18 | approval arguments `{"x":"<img src=x onerror=alert(1)>"}` and a bidi-override comment | rendered as literal text; no element created (vitest + Playwright) | CON-010 |
| C-19 | logs during C-01…C-08 at `trace` | no cookie, code, state, verifier or token substring | SEC-002 |
| C-20 | `canonical.ts` on design/01's canonicalisation vectors | byte-identical tar and hash | POL-001 |
| C-21 | double click on "Stop all agents now" | one `StopAll` effect (same `request_id`) | API-007 |
| C-22 | an RPC whose handler is slower than `api.request_timeout`, called through the console | `DEADLINE_EXCEEDED` at the same deadline as over `:7443`; `RunProbe` keeps its own deadline | API-009 (limits and deadlines as `api.listen`) |
| C-28 | gRPC-web request with a 4 MiB + 1 byte message to a normal RPC, and a 16 MiB + 1 byte `ApplyBundle` | `RESOURCE_EXHAUSTED` from the API's limits before any handler runs (handler counter unchanged) | API-009 |
| C-23 | `console.enabled = true`, `console.listen = 10.0.0.5:7451`; a provider endpoint or `allowed_ips` entry `10.0.0.5` | refused by the compiler; the address is in `ForbiddenDestinations.implicit.listener_addrs` | PRV-010 |
| C-26 | `BeginDecisionResponse` without `verification_uri_complete` (Google, M0 L-K4) | the console opens `verification_uri`, shows `user_code` for typing, and the challenge completes; a non-`https:` URL is shown as text and not opened | CON-001, CON-010 |
| C-25 | issuer with `bearer = access_token`, `audience = fort-api`, `client_id = fort-cli`; access token `aud = fort-api`, ID token `aud = fort-cli` | sign-in succeeds; an ID token with `aud = fort-api` is rejected `login_rejected` | CON-007 |
| C-27 | Google-style setup: device client `tv-client`, console client `web-client` with a secret file; ID token `aud = web-client` | sign-in succeeds, and the session's API calls are authenticated; on `api.listen` a token with `aud = web-client` is also accepted (the issuer now accepts that client); a token for any third client is rejected; a console-client token with `aud = [web-client, account]`, `azp = web-client` is rejected (AUTH-005) | CON-007, AUTH-001, AUTH-005 |
| C-24 | Safari user agent on `GET /auth/login` over plain-HTTP loopback | the "use HTTPS mode or another browser" page; no login cookie set | CON-002 |
| C-30 | one principal at `console.max_sessions_per_principal` (5) signs in again, and another principal scripts 1,200 sign-ins | the first principal's own oldest session ends (`console_logout` `evicted`) and its cookie gets 401 `session_ended`; no other principal's session ends | CON-008 (SPA-414) |
| C-31 | 61 `GET /auth/login` in a minute from one peer, even with the IdP down; and 1,500 in 9 min 50 s while a real sign-in is pending | request 61 is 429 `login_rate_limited` with `Retry-After`, no cookie, no IdP request; the real callback still completes; with the limit off the same flood makes it `login_expired` | SPA-414 |

## 8. Contracts

Implemented from other docs: APR-001, APR-003, APR-008, APR-017, OPM-001 (by analogy, CON-001), RBAC-003, API-004, API-005, API-007, API-009, API-010, AUTH-012, SEC-002, ARC-006, ENF-011 (fail closed applies to every check above), POL-001.

New (prefix CON, owned by this doc):

- **CON-001** — The ordinary console SPA can only begin, inspect or cancel an approval decision. Completion uses the existing OIDC/Slack paths or the dedicated local confirmation route defined in design/18 §4; no gRPC-web decision-completion operation exists. Its own routes are exactly design/17 §2.2, extended only with design/18's routes; the SPA can only call `BeginDecision`, `GetChallenge` and `CancelChallenge` for decisions. *Test:* C-11, C-12; M25c dedicated-route tests.
- **CON-002** — The session cookie is `__Host-fort_session` with `HttpOnly`, `Secure`, `SameSite=Strict` and `Path=/`, holds 256 random bits and is stored only as its SHA-256; no IdP token is ever sent to the browser. *Test:* C-01.
- **CON-003** — Every gRPC-web request on the console listener is refused unless its `Origin` equals `console.public_origin` and its `x-fort-csrf` equals the session's CSRF token, checked before the body is read and before the API router is reached. *Test:* C-06, C-07.
- **CON-004** — The console listener authenticates only sessions: it removes every client `authorization` header before the API router. `api.listen` and the admin socket never read cookies. *Test:* C-08, C-09.
- **CON-005** — Every console response carries the §3.8 security headers, and the built assets reference no origin but their own. *Test:* C-13, C-14.
- **CON-006** — fortd refuses to start with the console enabled on a non-loopback `console.listen` without an operator TLS certificate. *Test:* C-15.
- **CON-007** — OIDC sign-in uses authorization code with PKCE (S256). The PKCE verifier and the pending-login record are held only by fortd; the browser carries only `state` (in the authorization redirect and the `__Host-fort_login` cookie) and the authorization request's parameters, including `nonce` and the code challenge. Each pending login is single use and valid for at most 10 minutes. The callback requires its `state` to equal the login cookie's, and the ID token's `nonce` to equal the pending login's. Local sign-in follows AUTH-014…018 instead; it never fabricates an OIDC exchange or token. *Test:* C-01…C-05; M25b local sign-in tests.
- **CON-008** — A console session ends on sign-out, after `console.session_idle` without a call, after `console.session_max`, when a refresh fails, when its principal is disabled, and at fortd restart; an ended session is never accepted again. Local sessions also end on a credential epoch change, reset or revocation; every subsequent request checks current state. *Test:* C-16, C-17; M25b local-session tests.
- **CON-009** — Console calls are authorised by the same `AuthzLayer` and permission rules as `api.listen`, as the signed-in principal; there is no console-only permission or service identity. *Test:* C-10.
- **CON-010** — Text that comes from the API is rendered only as text, never as markup or as a link, and every approval display shows `arguments_notice` and `grant_hash_prefix`. *Test:* C-18.

## 9. Open items

**Owner decisions (PR #146, 2026-11-03):**
- **D10** "Decision: D10 (a) plain HTTP only on a loopback console listener; amend API-001" (https://github.com/spawningpool/fort/pull/146#issuecomment-6610951709): §3.9, API-001.
- **D1** "Decision: D1 (a) standard browser sign-in, tokens kept by fortd" (https://github.com/spawningpool/fort/pull/146#issuecomment-6609804574): §3.1.
- **D2** "Decision: D2 (a) console step-up reuses the device-code confirmation" (https://github.com/spawningpool/fort/pull/146#issuecomment-6609807193): §3.4.
- **D3** "Decision: D3 (a) amend the SPEC: full console, optional, off by default" (https://github.com/spawningpool/fort/pull/146#issuecomment-6609809950): SPEC §3.11, §4.3, §5, §6. **Default superseded** by the owner's `Decision:` on PR #324 ("Enable the console by default unless explicitly disabled, superseding the opt-in default in design/17 D3"): https://github.com/spawningpool/fort/pull/324#issuecomment-6891668860.
- **D4** "Decision: D4 (a) no secret upload in the console; show the CLI command" (https://github.com/spawningpool/fort/pull/146#issuecomment-6609812666): §1.2.

**Decided as recommended (coordinator, 2026-11-03):**
- **D5** gRPC-web to the existing services, plus a sign-in-only BFF.
- **D6** Served by fortd on `console.listen`.
- **D7** Loopback by default; operator certificate otherwise.
- **D8** The TypeScript toolchain of §2.5.
- **D9** In-memory sessions.

**Open, not blocking the first cards:**
- **O-1** The hourly allow/ask/deny chart needs counts per hour. No RPC returns them, and counting `tool_call_decided` entries through `QueryLedger` over 24 h can mean tens of thousands of entries. Recommendation: the first release shows the `GetStats` counters only, and a later card adds time buckets to `GetStats` (an additive proto change, owner review).
- **O-2** RP-initiated logout at the IdP. Recommendation: later; sign-out ends the Fort session only.
- **O-3** Ledger export as a browser download (server stream → file). Recommendation: later; the CLI covers it.
- **[live]** none. The console uses no OpenShell surface.

## 10. Issues for the lead

- SPEC §3.11, §4.3, §5 and §6, design/06 §1, design/05 §1, design/03 §1, architecture §A, §B and §G and the roadmap are amended in the same PR (D3; listed under "Doc changes"). The owner accepted D1 and D3 (§9).
- design/04 §2.3 gains the three `console_*` entry kinds (§6). M22a adds them to the catalogue and to `fort-core`'s entry-kind enum, an additive interface change listed in M22a's card.
- design/11 §3.6 gains one `doctor` check row (§3.9). M22b adds it.
