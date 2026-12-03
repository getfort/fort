# 05 — Identity and RBAC (`fort-authn`, `fort-authz`)

Status: draft for build, 2026-10-22. Owner prefixes: **AUTH**, **RBAC**. Reads with [`../architecture.md`](../architecture.md) §A (trust zones, sockets), §D (API and permissions), §E (tables), §G (keys) and [`../CONTRACTS.md`](../CONTRACTS.md). The approval flow that uses step-up is owned by [doc 03](03-approvals-and-step-up.md); protos are finalised in [doc 06](06-control-plane-api-and-reconciler.md); ledger entry format in [doc 04](04-evidence-ledger.md); install steps in [doc 11](11-install-and-operations.md); tables in [doc 15](15-data-model-and-extensibility.md) (authoritative). The `PolicyEngine` trait and the Cedar engine crate are defined in [doc 01](01-policy-language.md).

Markers: **[live]** = depends on behaviour not yet confirmed (IdP behaviour, a Cedar API detail, or the M0 spike); **[decision]** = decided: implement the stated recommendation (owner and lead sign-off, see the top of [`RESOLUTIONS.md`](RESOLUTIONS.md)).

---

**Adopted M25 extension (R119; design/18).** M25a adds vocabulary, local-account
persistence and fail-closed compatibility only; no local authentication provider
is wired. M25b supplies passwords/sessions, M25c fresh confirmation and M25d/e
provisioning/delivery. Sections below describing OIDC, Slack and service-account
tokens remain their respective paths; the local extension never synthesises an
OIDC issuer or gives a human a service-account token.

## 1. Purpose and scope

### 1.1 What this component does in v0

- **Authentication (`fort-authn`)**: OIDC (device flow only) for people; local tokens `arc_pat_…` for service accounts, including the bootstrap admin; the admin unix socket as the break-glass path; resolution of a principal on every API call; the step-up abstraction approvals use (OIDC device confirmation or a linked Slack user); the Slack identity link; the CLI's login, credential cache and refresh.
- **Authorisation (`fort-authz`)**: the permission catalogue, built-in and custom roles, bindings (user / group / service account × global / project), last-admin protection, anti-escalation, evaluation through `PolicyEngine::authorize` on Cedar with default deny, the per-RPC permission/resource map including `Apply`'s per-diff checks, and the `IdentityService` semantics.
- Every identity, token, role and binding change is a `system` ledger entry (RBAC-006).

### 1.2 What it does not do in v0

- No browser redirect/callback flow for the CLI or for step-up (architecture §G); the operator console's sign-in (authorization code + PKCE) is design/17's and reuses this doc's token verification unchanged. No SAML; no SCIM provisioning.
- Optional local passwords follow the separate adopted M25 track (design/18); no local groups (groups come only from verified IdP claims).
- No local tokens for people (OIDC or local accounts); tokens are for service accounts only.
- No forwarding of human identity to OpenShell (OpenShell has no on-behalf-of, extension-points §5); `fortd` talks to the gateway as its operator certificate and attribution lives in the ledger.
- No two-person policy changes, passkeys or device signers (seams below). Two-person **approvals** are in v0 (design/03 §3.15): each approver is a separate principal with their own `StepUpProof`, their own `approvals:decide` (APR-002) and their own anti-self-approval check (APR-003, APR-022). v0 does not require the approvers to hold different roles or come from different IdP groups.

### 1.3 Room left for later

| Later | Seam |
|---|---|
| Passkeys, device signer | `StepUpMethod` enum + core `OidcStepUp`-style provider (design/03 §2.4); `StepUpEvidence` is an enum |
| Approver groups for a two-person approval (Japan pack) | each decision already carries its principal and fresh groups (`StepUpProof.groups`); a rule naming groups would need a way to refer to IdP groups that POL-011 allows (design/03 §3.15) |
| More IdPs, SCIM | `[[auth.oidc.issuers]]` list; principals keyed by `(iss, sub)` |
| Conditional permissions (time windows, MFA level) | authz Cedar `context` record is reserved (empty in v0) |
| KMS-backed pepper | `tokens.pepper_id` column |
| Postgres | everything goes through `IdentityRepo` (ARC-009) |

---

## 2. Interfaces

### 2.1 Core types (`fort-core`)

```rust
pub struct PrincipalId(Ulid);
pub enum PrincipalKind { User, ServiceAccount, LocalUser } // is_human(): User or LocalUser
pub struct LocalUsername(String); // exact lowercase ASCII [a-z][a-z0-9-]{1,62}; unique per org
pub struct CredentialEpoch(i64); // private, positive; checked next(), exhaustion refuses
pub struct IssuerName(String);            // ^[a-z][a-z0-9-]{0,31}$  (config handle, e.g. "corp")
pub struct IssuerUrl(String);             // exact `iss` value
pub struct GroupKey { pub issuer: IssuerUrl, pub name: String }    // name 1..=256 bytes
pub struct ServiceAccountName(String);    // ^[a-z][a-z0-9-]{1,62}$
pub struct RoleName(String);              // ^[a-z][a-z0-9-]{1,62}$
pub struct BindingId(Ulid);
pub struct TokenId(Ulid);
pub struct TokenPrefix(String);           // ^[a-z2-7]{10}$
pub struct SlackTeamId(String);           // ^[TE][A-Z0-9]{2,20}$
pub struct SlackUserId(String);           // ^[UW][A-Z0-9]{2,20}$
pub struct ActorRef(String);              // "principal:<ulid>" | "break-glass:<uid>" | "system" | "plugin:<name>" (design/15 S8, R54); every `*_by` field

/// The 23 v0 permissions (architecture §D). Display/FromStr use "resource:verb".
pub enum Permission {
    ProjectsRead, ProjectsCreate, ProjectsDelete,
    AgentsRead, AgentsCreate, AgentsDelete, AgentsRestart, AgentsStop,
    ToolsRead, ToolsManage,
    PolicyRead, PolicyApply,
    ApprovalsRead, ApprovalsDecide,
    LedgerRead, LedgerExport,
    ProvidersRead, ProvidersManage,
    IdentitiesRead, IdentitiesManage,
    RolesManage,
    SystemRead, SystemAdmin,
}
impl Permission {
    pub const ALL: [Permission; 23];
    pub fn resource_kinds(self) -> ResourceKinds;     // see §2.11
}
pub enum Scope { Global, Project(ProjectId) }       // wire form "global" | "project:<ulid>"

/// The authenticated caller attached to every API request.
pub struct Caller {
    pub principal: CallerPrincipal,
    pub via: AuthVia,                    // Oidc{issuer: IssuerName} | LocalToken{token: TokenId} | BreakGlass{uid, pid}
    pub groups: Vec<GroupKey>,           // verified OIDC claims; empty for local accounts, tokens and break-glass
    pub credential_expires_at: Option<TimestampMs>,
}
pub enum CallerPrincipal { Principal { id: PrincipalId, kind: PrincipalKind }, BreakGlass }
```

M25a declares neutral `LocalSessionAuthority` and `LocalPasswordStepUp` in
`fort-core::local_auth`; bounded secret wrappers are redacted and not serialisable.
`AuthVia::LocalSession { session, credential_epoch }` is attribution, not evidence
that verification occurred. `fort-authn::VerifiedLocalCaller` has private fields,
no public constructor/Deserialize/Default and no provider in M25a; M25b alone
produces it after registry/current-epoch verification. `auth.local.enabled`
defaults false; enabled-but-unwired refuses configuration. No API caller can
supply the capability via a header or wire message.

`SubjectInput::User(id)` accepts either human kind for direct bindings; OIDC
issuer/sub selectors, placeholder claiming, group-cache writers and Slack links
stay OIDC-only. Local accounts never gain group-derived authority, even if a
forged in-process Caller carries groups. Last-admin and anti-escalation checks
count direct local-admin bindings and keep the existing service mutation path.
Local disable/re-enable advances epochs and invalidates derived authority;
Active permanent PHCs survive for fresh login, temporary/setup PHCs do not.

### 2.2 OIDC configuration

In `fortd.toml` (file owned by doc 06/11; this section owned here):

```toml
[auth]
clock_skew = "60s"                   # 0–300 s
max_token_lifetime = "24h"           # reject OIDC tokens with exp - iat greater than this; 5 min – 7 d
failed_auth_limit = 30               # failed authentications per peer address per minute, then 60 s lockout (RESOURCE_EXHAUSTED)
slack_group_max_age = "7d"           # 1 h – 30 d; Slack's sign-in and group freshness bound, see §3.6
last_admin_group_seen_within = "30d" # see §3.8

[[auth.oidc.issuers]]                # 0..=4 entries; none = OIDC disabled (tokens and break-glass only)
name = "corp"                        # IssuerName; unique
issuer = "https://login.acme.com/realms/acme"   # https only; exact match with `iss`; trailing slash significant
client_id = "fort"                   # public client with the device grant enabled
audience = "fort"                    # expected `aud`; default = client_id
bearer = "id_token"                  # id_token | access_token  [decision: id_token]
groups_claim = "groups"              # claim holding groups (array of strings, or a single string)
display_claim = "email"              # for display only; never used for authorisation
scopes = ["openid", "profile", "email", "offline_access"]
required_groups = []                 # if non-empty, users must carry ≥ 1 of these groups to authenticate
default = true                       # exactly one issuer is default when any are configured
step_up_params = { max_age = "0" }   # extra params on the step-up device authorisation request; ignored by Keycloak (default) and Google on the device endpoint (M0 L-K1) — kept for IdPs that honour it
step_up_freshness = "device_code"   # "device_code" (default) | "auth_time" (strict ≤ 120 s re-auth; IdP must force it) — owner decision 2026-10-23, M0 L-K1
jwks_refresh = "15m"                 # 5 min – 24 h; Cache-Control max-age honoured within [5 min, 24 h]
jwks_max_stale = "24h"               # use last-good JWKS at most this long after the last successful fetch; 1 min – 7 d, and ≥ 4 × http_timeout
http_timeout = "10s"                 # connect+total per IdP request; 1–30 s
allow_insecure_http = false          # true only for issuers on 127.0.0.1/localhost in development
```

Validation at startup (config error = daemon refuses to start): names unique; `issuer` parses as an `https` URL (or `http://127.0.0.1|localhost` with `allow_insecure_http`); `client_id` non-empty; exactly one `default` if any issuer; ≤ 4 issuers; durations in range. Discovery (`/.well-known/openid-configuration`) and JWKS are fetched asynchronously after start; failure is not a config error (§4).

`GetAuthConfig` (unauthenticated, `SystemService`, §2.14) exposes `{name, issuer, client_id, scopes, default}` per issuer so the CLI can start a device flow before it has any credential.

### 2.3 CLI login (device flow) and credential cache

```
fort login [--server HOST:7443] [--context NAME=default] [--issuer NAME] [--no-browser] [--ca-fingerprint SHA256]
fort login --token-stdin [--server …] [--context …]           # service-account token
fort logout [--context …]                                      # deletes the credential file; does not revoke anything
```

Device flow (RFC 8628), client side (`fort-authn::client::device`):

1. TLS to `--server`; TOFU-pin the CA fingerprint (SHA-256 of the root certificate DER) in `config.toml`, or verify `--ca-fingerprint` (AUTH-003; `--reset-trust` to replace).
2. `SystemService.GetAuthConfig` → choose `--issuer` or the default.
3. Fetch the IdP discovery document; require `device_authorization_endpoint` and `token_endpoint`.
4. `POST device_authorization_endpoint` with `client_id`, `scope`.
5. Print `verification_uri` and `user_code` (and open `verification_uri_complete` unless `--no-browser`).
6. Poll `token_endpoint` (`grant_type=urn:ietf:params:oauth:grant-type:device_code`) every `interval` (default 5 s); `slow_down` adds 5 s; `authorization_pending` continues; `access_denied`/`expired_token` stop with an error; total wait ≤ `min(expires_in, 15 min)`.
7. Call `IdentityService.WhoAmI` with the bearer; on success write the credential file.

Credential cache:

| Item | Value |
|---|---|
| Directory | `$XDG_CONFIG_HOME/fort/` (default `~/.config/fort/`, Linux and macOS), mode 0700 |
| Contexts | `config.toml` (0600): `[contexts.<name>] server, ca_fingerprint, issuer` |
| Credentials | `credentials/<context>.json`, mode 0600, written atomically (temp file + rename) |
| Refusal | the CLI refuses to read a credential file or directory that is group- or world-accessible, or not owned by the current uid (AUTH-008), and says how to fix it |
| Env override | `FORT_TOKEN` (service-account token) takes precedence over the file; never written to disk by the CLI |

```json
{ "version": 1, "kind": "oidc", "issuer": "https://login.acme.com/realms/acme", "issuer_name": "corp",
  "bearer": "id_token", "id_token": "…", "access_token": "…", "refresh_token": "…",
  "expires_at_ms": 1792646400000, "principal_id": "01JB…" }
{ "version": 1, "kind": "token", "token": "arc_pat_…" }
```

Refresh: before each RPC, if `expires_at - now < 60 s` and a `refresh_token` exists, refresh (`grant_type=refresh_token`) under an exclusive `flock` on the credential file (concurrent CLI processes refresh once). On `UNAUTHENTICATED token_expired` the CLI refreshes once and retries the RPC once. If the refresh response lacks a new ID token while `bearer = "id_token"` (**[live]** per IdP — M0: in progress, L-K2, see M0-report), or returns `invalid_grant`, the CLI deletes the file and asks for `fort login`.

### 2.4 Local tokens (service accounts only)

```
format   arc_pat_<prefix>_<secret>
prefix   10 chars [a-z2-7] = 50 random bits (RFC 4648 base32 alphabet, lowercase, no padding); unique, looked up
secret   52 chars [a-z2-7] = 32 random bytes (OsRng), base32 lowercase without padding
total    71 chars; regex ^arc_pat_[a-z2-7]{10}_[a-z2-7]{52}$
hash     argon2id v0x13, m = 19456 KiB, t = 2, p = 1, output 32 B, salt 16 random bytes,
         secret (K) = pepper (32 B from /var/lib/fort/keys/token.pepper); stored as a PHC string
```

- **Issue** (`IssueToken`): only for service accounts; `ttl` default 90 d, min 1 h, max 365 d (no non-expiring tokens); ≤ 10 active tokens per service account; the full token is returned once in the response and never again (AUTH-002, API-002). Prefix collisions are retried (≤ 5 times).
- **Verify**: format check → `IdentityRepo::find_token_by_prefix` → if missing, revoked, expired or principal disabled → `token_invalid` → argon2 verify (constant-time compare inside `argon2`) → `Caller`. All failure causes return the same `token_invalid` status (AUTH-007). Unknown prefixes never run argon2.
- **Cost control**: at most 4 concurrent argon2 verifications (semaphore); waiting > 2 s → `UNAVAILABLE authn_busy`. A verified-token cache maps `HMAC-SHA256(pepper, token)` → `(token_id, principal_id, expires_at)`, TTL 300 s, 4,096 entries LRU; entries are evicted synchronously by `RevokeToken`, `DeleteServiceAccount` and `DisablePrincipal` before those RPCs return (AUTH-007).
- **Revocation**: sets `revoked_at`; idempotent; rows are kept (audit). **Expiry**: passive (checked on use); `last_used_at` is written at most once per 5 min per token.

### 2.5 Service accounts

`CreateServiceAccount{name, description}` creates a principal of kind `service_account`. It has no groups, cannot complete approvals (no step-up method exists for it — APR-001), and gets permissions only through direct bindings. `DeleteServiceAccount` revokes all its tokens, deletes its bindings (last-admin check applies) and marks the principal disabled; the row and id are never reused.

### 2.6 Bootstrap admin

Created by `fort up` (doc 11) on first install:

1. `fort up` runs as root. After `fortd` is ready it connects to `/run/fort/admin.sock` (break-glass, §2.7).
2. Via the socket: `CreateServiceAccount{name: "bootstrap-admin"}` → `BindRole{service_account, role: admin, scope: global}` → `IssueToken{ttl: 24h, description: "bootstrap"}`.
3. Writes the token to the **invoking user's** credential file for context `local` (`$SUDO_UID`'s home when run under sudo, else root's), mode 0600, owned by that uid, with the CA fingerprint read from `/etc/fort/ca.pem` (no TOFU prompt needed: root read the CA locally). The token is never printed to stdout, stderr or the journal (AUTH-009).
4. Prints the path and next steps: configure `[[auth.oidc.issuers]]`, `fort login`, bind a user or IdP group to `admin`, then `fort identity sa delete bootstrap-admin`.
5. Re-running `fort up` (OPS-001) does nothing if any principal holds `admin` globally (OPS-013; a bound IdP group counts too). `fort up --reissue-bootstrap-token` revokes its existing tokens and repeats step 2's `IssueToken` and step 3.

### 2.7 Admin socket (break-glass, AUTH-004)

- `/run/fort/admin.sock`, created by `fortd` with owner `fort:fort`, mode 0660; the parent directory `/run/fort` is 0751 `fort:fort`.
- Serves the same gRPC services as `:7443` (tonic over UDS), without TLS and without bearer tokens. Implementation note (M0: L-L3, spike/evidence/L-L3/): tonic 0.14.6 serves one service set on TCP and UDS with shared state; per request `UdsConnectInfo.peer_cred` gives uid/gid/pid but is an `Option` — `None` must reject; the accept-time check below is a `SO_PEERCRED` filter on the `UnixListenerStream` (verified to reject a `nobody` client).
- On accept: `SO_PEERCRED` → `(pid, uid, gid)`. Allowed iff `uid == 0`, or `gid == gid(fort)`, or `gid(fort)` is in the supplementary groups read from `/proc/<pid>/status` (`Groups:` line) immediately after accept. The groups are read only when uid 0 and the primary gid don't already decide, so `/proc` mounted `hidepid` refuses neither (SPA-344); when they are read, any read failure → reject. macOS (development only): only uid 0 or primary gid `fort` is accepted; supplementary groups are not read (reading them needs `LOCAL_PEERCRED`, i.e. `nix` or `unsafe`; owner decision on PR #104). Rejected peers are closed without a response and logged at `warn` with uid/pid.
- The caller is `CallerPrincipal::BreakGlass`. Cedar policy `builtin:break-glass` permits every permission on every resource (§2.13); break-glass can do everything **except** complete approval decisions (it has no step-up method; APR-001) and except bypassing last-admin protection (RBAC-007 still applies, though break-glass itself never needs a binding).
- Every accepted connection writes `system: break_glass_session {uid, gid, pid, exe}` (`exe` from `/proc/<pid>/exe`, best effort), and every mutating call records `by = "break-glass:<uid>"` (AUTH-013).
- CLI: `sudo fort admin <subcommand>` uses the socket (e.g. `admin token issue --service-account ci`, `admin bind …`, `admin release`).

### 2.8 Principal resolution (every API call)

```rust
#[async_trait]
pub trait Authenticator: Send + Sync {
    /// Resolve the caller of one request. Never returns a partially-verified caller.
    async fn authenticate(&self, req: &RequestCredentials) -> Result<Caller, AuthnError>;
}
pub enum RequestCredentials<'a> {
    Bearer { header: &'a str, peer: SocketAddr },       // TLS listener :7443
    UnixPeer { uid: u32, gid: u32, pid: u32, groups: &'a [u32] },   // admin socket
}
#[derive(thiserror::Error, Debug)]
pub enum AuthnError {
    #[error("credentials missing")]    Missing,          // UNAUTHENTICATED credentials_missing
    #[error("credentials malformed")]  Malformed,        // UNAUTHENTICATED credentials_malformed
    #[error("token invalid")]          Invalid,          // UNAUTHENTICATED token_invalid
    #[error("token expired")]          Expired,          // UNAUTHENTICATED token_expired (OIDC only: lets the CLI refresh)
    #[error("issuer not configured")]  UnknownIssuer,    // UNAUTHENTICATED token_invalid (same wire code as Invalid)
    #[error("principal disabled")]     Disabled,         // UNAUTHENTICATED token_invalid (no oracle)
    #[error("group requirement")]      GroupRequired,    // PERMISSION_DENIED required_group_missing
    #[error("rate limited")]           RateLimited,      // RESOURCE_EXHAUSTED auth_rate_limited
    #[error("authentication unavailable")] Unavailable,  // UNAVAILABLE authn_unavailable (JWKS never fetched, store down)
    #[error("busy")]                   Busy,             // UNAVAILABLE authn_busy
}
```

Algorithm (`principal.rs`):

1. Exactly one `authorization` metadata value, scheme `Bearer` (case-insensitive), single space, token ≤ 8 KiB; else `Malformed` (none → `Missing`). `SystemService.Health` and `GetAuthConfig` skip authentication.
2. If the token matches the `arc_pat_` regex → local token path (§2.4).
3. Else if it is a JWS compact serialisation (three base64url segments) → OIDC path (§3.1).
4. Else → `Malformed`.
5. Resolve the principal; refuse disabled principals (AUTH-012); attach groups (OIDC only).
6. Failed authentications count toward `failed_auth_limit` per peer IP.

### 2.9 Step-up abstraction (used by doc 03)

Placement (R78, R86): the step-up interface has **one** definition, in `fort-core` (design/03 §2.1 and §2.4): `Decision` (was `ApprovalDecision` here), `GrantScope`, `ChallengeId`, `StepUpChallenge` (the persisted challenge row, with `binding_digest`), `StepUpMethod`, `BindingDigest`, and in `fort-core::stepup` the trait `OidcStepUp`, `StepUpBinding`, `PrincipalOidc`, `DeviceStart`, `StepUpProof`, `StepUpEvidence` and `StepUpError` (variants below — this doc owns them). `fort-authn` implements `OidcStepUp` (`stepup::OidcDeviceFlow`, M07c; behaviour §3.4) and provides the Slack verifier below; it calls nothing in `fort-warden-approvals` (the API and notify-slack call `ApprovalBook::decide`, design/03 §2.4). `fort-notify-slack` may name `SlackInteraction` and `SlackVerifier` because it depends on `fort-authn` (architecture §B).

```rust
// fort-authn::stepup — authn's own step-up surface (M07c). Everything else is core (design/03 §2.4).
use fort_core::approval::{ApprovalId, Decision, GrantScope};
use fort_core::stepup::{OidcStepUp, StepUpProof, StepUpError};

/// Implements core OidcStepUp over the configured issuers (§3.4). Holds device codes in memory only.
pub struct OidcDeviceFlow { /* issuers, http client, device codes keyed by ChallengeId */ }
impl OidcDeviceFlow {
    /// Verifies with `authn`'s key caches; refuses a step-up parameter set twice with different values.
    pub fn new(authn: &OidcAuthenticator, auth: &AuthConfig, step_up: &StepUpConfig) -> Result<Self, OidcConfigError>;
}
impl OidcStepUp for OidcDeviceFlow { /* begin, await_proof, forget — §3.4 */ }

pub struct SlackInteraction {                  // built by fort-notify-slack after its MAC and card checks (design/03 §3.7)
    pub team: SlackTeamId, pub user: SlackUserId,
    pub action_ts: String, pub message_ts: String,      // M0 L-K5: the callback has no envelope_id
    pub approval_id: ApprovalId, pub grant_hash: GrantHash,   // the approval's full hash, whose prefix matched the claims
    pub decision: Decision, pub grant_scope: GrantScope,
}

/// Concrete type, not a trait: notify-slack holds it (injected by fortd). Builds a proof from a Slack press.
pub struct SlackLinks { /* IdentityRepo, Clock, codes and per-Slack-account failures in memory */ }
impl SlackLinks { pub fn new(identities: Arc<dyn IdentityRepo>, clock: Arc<dyn Clock>) -> Self; } // impl SlackLinker (§2.10)

pub struct SlackVerifier { /* SlackLinker, IdentityRepo, Clock, slack_group_max_age */ }
impl SlackVerifier {
    pub fn new(linker: Arc<dyn SlackLinker>, identities: Arc<dyn IdentityRepo>, clock: Arc<dyn Clock>,
               slack_group_max_age: Duration) -> Self;
    /// Resolves the linked principal (§3.5) and returns the core proof: `challenge: None`, `method: Slack`,
    /// `binding_digest = StepUpBinding{i.approval_id, i.grant_hash, i.decision, i.grant_scope, principal}.digest()`,
    /// `groups` = what `linked_user` leaves, `evidence = Slack{team, user, action_ts, message_ts}`.
    pub async fn verify_slack(&self, i: &SlackInteraction) -> Result<StepUpProof, StepUpError>;
    /// The checks of §3.5 for any Slack button (approve, deny, Stop): the linked, enabled user,
    /// signed in within `slack_group_max_age`, with `groups` cleared unless observed within it (SPA-664).
    pub async fn linked_user(&self, team: &SlackTeamId, user: &SlackUserId) -> Result<Principal, StepUpError>;
}
// Consumption is single-use and transactional: doc 03's ApprovalRepo::decide_and_grant(...) marks the
// challenge consumed in the same transaction as decision + grant (APR-006), conditionally on
// consumed_at IS NULL, binding_digest = DecisionUnit.binding_digest (= expected, R98), expires_at > now.

// fort-core::stepup — the single StepUpError (R78), shown here because this doc owns its variants
#[derive(thiserror::Error, Debug)]
pub enum StepUpError {
    #[error("no step-up method available for this principal")] MethodUnavailable,   // service accounts, break-glass
    #[error("caller is not the challenger")]                   NotChallenger,
    #[error("challenge expired")]                              Expired,
    #[error("challenge already consumed")]                     AlreadyConsumed,
    #[error("binding mismatch")]                               BindingMismatch,
    #[error("signed-in subject is not the challenger")]        SubjectMismatch,
    #[error("authentication too old: {0:?}")]                  StaleAuthentication(Duration),
    #[error("auth_time missing")]                              AuthTimeMissing,
    #[error("nonce mismatch")]                                 NonceMismatch,
    #[error("nonce missing")]                                  NonceMissing,        // design/03 §3.6 step 6 (R108)
    #[error("invalid ID token")]                               InvalidToken,        // design/03 §3.6 steps 1–3 (R108)
    #[error("identity provider denied")]                       IdpDenied,
    #[error("identity provider unavailable")]                  IdpUnavailable,
    #[error("Slack user not linked")]                          SlackUserNotLinked,
    #[error("cached groups too old; sign in with `fort login`")] SlackGroupsStale,
    #[error("principal disabled")]                             PrincipalDisabled,
    #[error("internal")]                                       Internal,
}
impl StepUpError {
    /// The challenge's `failure` (design/03 §2.1 `StepUpFailure`), or None when the error does not end the challenge
    /// (NotChallenger, AlreadyConsumed, BindingMismatch, the Slack-only errors, Internal). The one mapping (R108).
    pub fn failure(&self) -> Option<StepUpFailure>;
}
```

### 2.10 Slack identity link (`LinkSlackUser`)

Two-sided proof (AUTH-011) [decision]: the link is started by the person themselves with their own OIDC credential and completed from Slack by the same person.

1. `IdentityService.LinkSlackUser{}` — caller must be an OIDC user (not a service account, not break-glass). Returns `{code, expires_at}`: 8 chars `[A-Z2-7]`, valid 10 min, single use; held in memory only. Five wrong codes from one Slack account within 10 min lock that account out of linking for 10 min, and a code it sends while locked is burned (owner decision on PR #90).
2. The person sends `link <code>` to the Fort Slack app (DM or `/fort link <code>`). `fort-notify-slack` passes `(team, user, code)` to `SlackLinker::complete`.
3. `complete`: code valid and unexpired; the Slack user is not linked to another principal (one Slack user ↔ one principal, one principal ↔ one Slack user); principal not disabled → store `(slack_team_id, slack_user_id)` → `system: identity_changed{change: slack_linked}`. The bot replies in Slack with the principal's display name.
4. `UnlinkSlackUser{principal_id}` — the principal themselves, or `identities:manage` → `system: identity_changed{change: slack_unlinked}`.

```rust
#[async_trait]
pub trait SlackLinker: Send + Sync {
    async fn begin(&self, caller: &Caller) -> Result<LinkCode, LinkError>;
    async fn complete(&self, code: &str, team: &SlackTeamId, user: &SlackUserId) -> Result<PrincipalId, LinkError>;
    async fn resolve(&self, team: &SlackTeamId, user: &SlackUserId) -> Result<Option<PrincipalId>, StoreError>;
}
```

Why not admin-driven linking: an admin who can link any Slack account to any principal could link their own Slack account to a colleague's principal and approve as that colleague, defeating APR-003 (no self-approval).

### 2.11 Permission catalogue, resources and built-in roles (RBAC-001)

| Permission | Resource kinds | Global-only |
|---|---|---|
| `projects:read` | Project | |
| `projects:create` | System | yes |
| `projects:delete` | Project | |
| `agents:read` `agents:create` `agents:delete` `agents:restart` `agents:stop` | Project | |
| `tools:read` `tools:manage` | Project | |
| `policy:read` `policy:apply` | Project, System | |
| `approvals:read` `approvals:decide` | Project | |
| `ledger:read` `ledger:export` | Project (agent and tool streams), System (`system` stream) | |
| `providers:read` `providers:manage` | Project (providers are registered per OpenShell workspace) | |
| `identities:read` `identities:manage` | System | yes |
| `roles:manage` | System | yes |
| `system:read` `system:admin` | System | yes |

Global-only permissions are never granted by a project-scoped binding (RBAC-009): there is no Project resource they apply to.

Built-in roles (exactly architecture §D; immutable, undeletable):

| Role | Permissions |
|---|---|
| `admin` | all 23 |
| `operator` | `projects:read`, `agents:read`, `agents:create`, `agents:delete`, `agents:restart`, `agents:stop`, `tools:read`, `tools:manage`, `policy:read`, `policy:apply`, `approvals:read`, `approvals:decide`, `ledger:read`, `providers:read` |
| `approver` | `approvals:read`, `approvals:decide`, `agents:read`, `tools:read`, `ledger:read`, `projects:read` |
| `viewer` | `projects:read`, `agents:read`, `tools:read`, `policy:read`, `approvals:read`, `ledger:read`, `providers:read`, `identities:read`, `system:read` |

Per-RPC target (used by the authz tower layer). RBAC-003 option values are a catalogue permission, `authenticated`, `none` or `step_up`; `step_up` is reserved and no v0 RPC declares it (R45). RPC names are design/06 §2.3's (final proto text there).

| RPC | Permission | Resource |
|---|---|---|
| `PolicyService.ValidateBundle`, `DiffBundle`, `GetActiveBundle`, `GetRule` | `policy:read` | System; or Project p when the request sets `project = p` (response then restricted to that project's files and changes) |
| `PolicyService.ApplyBundle` | `policy:apply` + per diff (§3.7) | per diff |
| `ProjectService.ListProjects` / `GetProject` | `projects:read` | AnyProject / Project |
| `ProjectService.CreateProject` | `projects:create` | System (global binding only; API-010) |
| `AgentService.ListAgents`, `WatchAgents` | `agents:read` | AnyProject (results filtered per project) |
| `AgentService.GetAgent`, `RestartAgent`, `StopAgent` | `agents:read` / `agents:restart` / `agents:stop` | the agent's Project |
| `AgentService.StopAll` | `agents:stop` | System (global binding only, STP-004) |
| `AgentService.ReleaseAgent`, `ReleaseAll` | `system:admin` | System |
| `ToolService.ListToolServers`, `ListToolSecrets` / `GetToolServer` | `tools:read` | AnyProject / Project |
| `ToolService.PutToolSecret`, `DeleteToolSecret`, `GetToolLogs`, `RestartTool` | `tools:manage` | the tool server's Project |
| `ApprovalService.ListApprovals`, `WatchApprovals` / `GetApproval` | `approvals:read` | AnyProject / Project |
| `ApprovalService.BeginDecision` | `approvals:decide` | the agent's Project |
| `ApprovalService.GetChallenge`, `CancelChallenge` | `approvals:decide`; the handler also requires caller = challenger | challenge → approval → the agent's Project |
| `LedgerService.*` (`QueryLedger`, `ListStreams`, `GetCheckpoint`, `VerifyRange` / `ExportLedger`) on `agent:<id>` / `tools:<id>` | `ledger:read` / `ledger:export` | that Project |
| `LedgerService.*` on `system` / `gateway` | `ledger:read` / `ledger:export` | System |
| `IdentityService.WhoAmI`, `LinkSlackUser`, `UnlinkSlackUser` (self) | `authenticated` | — |
| `IdentityService.ListPrincipals`, `ListRoles`, `ListRoleBindings`, `ListTokens` | `identities:read` | System |
| `IdentityService.CreateServiceAccount`, `DeleteServiceAccount`, `IssueToken`, `RevokeToken`, `DisablePrincipal`, `EnablePrincipal`, `UnlinkSlackUser` (others) | `identities:manage` | System |
| `IdentityService.PutRole`, `DeleteRole`, `BindRole`, `UnbindRole` | `roles:manage` (+ RBAC-008) | System |
| `ProviderService.ListProviders`, `GetProvider` / `RegisterProvider`, `RotateProvider`, `DeleteProvider` | `providers:read` / `providers:manage` | AnyProject or Project / Project |
| `SystemService.Health`, `GetAuthConfig` | `none` | — |
| `SystemService.GetRuntimeInfo`, `GetStats` | `system:read` | System |

No RPC completes an approval decision: fortd completes the OIDC step-up itself (APR-001); `approvals:decide` is re-checked with the proof's groups at decision time (APR-002).

`AnyProject` passes the layer if the caller is allowed on System or on at least one project; the handler then filters each item by project. A request naming a project the caller is not authorised for returns `PERMISSION_DENIED` whether or not the project exists (no existence oracle).

### 2.12 Custom roles and bindings

- **Custom role**: `name` (RoleName, not a built-in name, not starting with `builtin` or `arc-`), `description` ≤ 256, `permissions` non-empty set of catalogue permissions. Input accepts `resource:*` wildcards (`agents:*`), expanded at write time; stored expanded and sorted. Unknown permission → `INVALID_ARGUMENT` naming it (RBAC-011). ≤ 100 custom roles.
- **Binding**: `{subject, role, scope}` with subject one of:
  - `user` — an existing user principal id, or `oidc {issuer_name, subject}` which resolves the principal or creates a placeholder user principal for `(iss, sub)` (so a binding can be made before first login). Binding by email is not supported: email claims are mutable and not unique across IdPs [decision].
  - `group` — `{issuer_name, name}`; stored as `GroupKey{issuer: <issuer URL>, name}`, so the same group name from another issuer never matches (RBAC-010).
  - `service_account` — an existing service account id.
- **Scope**: `global` or `project:<id>` (input may give a project name; stored as the ProjectId). A project-scoped binding whose role has no Project-applicable permission is rejected (`INVALID_ARGUMENT role_grants_nothing_at_project_scope`). Bindings to a deleted project are kept (they match nothing; `ListRoleBindings` marks them `stale`), so a re-created project with the same name does not inherit them. `project:00000000000000000000000000` (the nil id) is reserved for the global probe (§2.13) and refused (`INVALID_ARGUMENT reserved_scope`); a stored binding to it matches nothing. A removed project's history stays readable: a global holder with `ledger:read` or `ledger:export` reads its agent and tool-server streams through all five ledger calls (`GetCheckpoint` and `VerifyRange` check a removed project's streams on System), while a project-scoped binding to it matches nothing (SPA-491, owner's decision).
- ≤ 10,000 bindings. Duplicate `(subject, role, scope)` → returns the existing binding with `already_existed = true` and writes no ledger entry.

### 2.13 Cedar model for humans (`fort-warden-cedar`, module `authz`)

Static schema, generated from the catalogue (it changes only when the catalogue changes in a release):

```cedar
namespace Fort::Authz {
  entity System;
  entity Project in [System];
  entity Group;
  entity User in [Group];
  entity ServiceAccount;
  entity BreakGlass;

  action "projects:read"    appliesTo { principal: [User, ServiceAccount, BreakGlass], resource: [Project], context: {} };
  action "projects:create"  appliesTo { principal: [User, ServiceAccount, BreakGlass], resource: [System],  context: {} };
  action "projects:delete"  appliesTo { principal: [User, ServiceAccount, BreakGlass], resource: [Project], context: {} };
  action "agents:read"      appliesTo { principal: [User, ServiceAccount, BreakGlass], resource: [Project], context: {} };
  // agents:create, agents:delete, agents:restart, agents:stop,
  // tools:read, tools:manage, approvals:read, approvals:decide,
  // providers:read, providers:manage                 → resource: [Project]
  action "policy:read"      appliesTo { principal: [User, ServiceAccount, BreakGlass], resource: [Project, System], context: {} };
  // policy:apply, ledger:read, ledger:export        → resource: [Project, System]
  action "identities:read"  appliesTo { principal: [User, ServiceAccount, BreakGlass], resource: [System],  context: {} };
  // identities:manage, roles:manage, system:read, system:admin → resource: [System]
}
```

Entities: `System::"fort"`; `Project::"<ProjectId>"` in System (static, rebuilt when projects change: after `CreateProject`, after every apply commit, and when the reconciler completes a removal, each before it answers or moves on); per request the principal — `User::"<PrincipalId>"` with parents `Group::"<iss>#<name>"` (`%` and `#` in `<iss>` percent-encoded, so the key is unambiguous) for each group in the verified token (or proof), `ServiceAccount::"<PrincipalId>"`, or `BreakGlass::"local"` — plus the Group entities themselves.

**Roles are not entities and not action groups.** Each binding is compiled to one `permit` whose action list is the role's permissions, expanded. This keeps the schema static (role edits never touch it), makes every policy self-describing, and lets a project-scoped binding list only Project-applicable actions:

```cedar
@id("binding:01JB8ZQ4W3V6Y1N2T5R7K9M0PA")
@fort_role("approver")
permit (
  principal in Fort::Authz::Group::"https://login.acme.com/realms/acme#sre-oncall",
  action in [Fort::Authz::Action::"agents:read", Fort::Authz::Action::"approvals:decide",
             Fort::Authz::Action::"approvals:read", Fort::Authz::Action::"ledger:read",
             Fort::Authz::Action::"projects:read", Fort::Authz::Action::"tools:read"],
  resource in Fort::Authz::Project::"01JA2M3N4P5Q6R7S8T9V0W1X2Y"
);

@id("binding:01JB9A0B1C2D3E4F5G6H7J8K9M")
@fort_role("admin")
permit (
  principal == Fort::Authz::ServiceAccount::"01JB7Y…",
  action in [ /* all 23 */ ],
  resource in Fort::Authz::System::"fort"
);

@id("builtin:break-glass")
permit (principal is Fort::Authz::BreakGlass, action, resource);
```

Cedar 4.14.0 (M0: L-L1, spike/evidence/L-L1/): `principal is BreakGlass` with unconstrained action and resource passes strict validation; the per-request principal and its Group parents are merged into the static entities by clone + `add_entities`, O(static) — 35 µs with 10 static entities, 268 µs with 1,000.

Subject forms: user → `principal == User::"<id>"`; service account → `principal == ServiceAccount::"<id>"`; group → `principal in Group::"<iss>#<name>"`. Scope: global → `resource in System::"fort"` (projects are in System, so global covers every project); project → `resource in Project::"<id>"`. There are no `forbid` policies in v0; default deny is Cedar's (RBAC-002). Disabled principals are rejected before Cedar (AUTH-012).

Neutral input and call (types in `fort-warden-policy::authz_ir`, doc 01):

```rust
pub struct AuthzIr {
    pub revision: u64,                                      // increments on every identity change
    pub projects: BTreeSet<ProjectId>,
    pub roles: BTreeMap<RoleName, BTreeSet<Permission>>,    // built-in + custom
    pub bindings: Vec<BindingIr>,                           // sorted by id
}
pub struct BindingIr { pub id: BindingId, pub subject: Subject, pub role: RoleName, pub scope: Scope }
pub enum Subject { User(PrincipalId), ServiceAccount(PrincipalId), Group(GroupKey) }

pub struct AuthzRequest { pub principal: AuthzPrincipal, pub permission: Permission, pub resource: AuthzResource }
pub enum AuthzPrincipal { User { id: PrincipalId, groups: Vec<GroupKey> }, ServiceAccount { id: PrincipalId }, BreakGlass }
pub enum AuthzResource { System, Project(ProjectId) }
pub struct AuthzVerdict {
    pub allowed: bool,
    pub determining: Vec<String>,          // "binding:<id>" or "builtin:break-glass", sorted
    pub engine: EngineId,
    pub error: Option<EngineFailure>,      // Some ⇒ allowed == false
}
```

```rust
// fort-core::identity — the neutral seam (R78): approvals (check 8) and notify-slack (stop button) authorise through it
// without depending on this crate; fortd injects the Authorizer below.
pub enum AuthzTarget { System, Project(ProjectId), AnyProject }
pub enum ProjectSet { All, Some(BTreeSet<ProjectId>) }
pub trait PermissionCheck: Send + Sync {
    fn check(&self, caller: &Caller, perm: Permission, target: AuthzTarget) -> bool;   // false on any error (fail closed)
    fn allowed_projects(&self, caller: &Caller, perm: Permission) -> ProjectSet;
}

// fort-authz::authorizer — implements PermissionCheck
pub struct Authorizer {
    engine: Arc<dyn PolicyEngine>,
    loaded: RwLock<Option<Arc<LoadedAuthz>>>,  // swapped atomically after every identity change; None until the first load
}
impl Authorizer {
    pub fn check(&self, caller: &Caller, perm: Permission, target: AuthzTarget) -> AuthzOutcome {
        // 1. disabled principals never reach here (authn rejects them)
        // 2. AnyProject: allowed on System, else on any project in loaded.projects
        // 3. engine.authorize(&loaded, &AuthzRequest{ principal: caller.into(), permission: perm, resource })
        // 4. verdict.error.is_some() ⇒ Deny + `error` log (fail closed)
    }
    pub fn allowed_projects(&self, caller: &Caller, perm: Permission) -> ProjectSet;  // for list filtering
    pub fn rebuild(&self, ir: &AuthzIr) -> Result<(), PolicyError>;  // swaps only if the new set loads; else keeps the old one, degraded (RBAC-012)
    pub fn degraded(&self) -> bool;                                 // for Health
    pub fn holds_at(&self, caller: &Caller, perm: Permission, scope: &Scope) -> bool;  // for the guards (§3.9)
}
// AuthzError also has the role-change refusals UnknownPermission(String), BuiltinRoleImmutable,
// InvalidRole(&'static str), TooManyRoles, RoleInUse, and Store (a store error, fail closed).
```

If `LoadedAuthz` fails to build at startup (compiler bug), every call is denied except break-glass, which is checked by a hard-coded rule in `Authorizer::check` so the system can be repaired (logged at `error`; `Health` degraded).

### 2.14 `IdentityService` (proto sketch; design/06 owns the final proto text)

RPC names follow design/06 §2.3 (R7, R45); `LinkSlackUser` is self-service with two-sided proof (AUTH-011), never `identities:manage`. **design/06 §2.4 is the only proto of record (R63)**; this sketch states the required fields and design/06 carries them (`Subject` oneof with issuer-bearing `OidcSubject`/`GroupRef`, `RoleBinding.stale/created_time/created_by`, `WhoAmIResponse.groups` as `GroupRef`, `IssueTokenRequest.service_account_id`, `Principal.last_seen_time/placeholder`); where a field number or name differs, design/06 wins.

```proto
service IdentityService {
  rpc WhoAmI(WhoAmIRequest)                       returns (WhoAmIResponse)          { option (fort.v1.permission) = "authenticated"; }
  rpc ListPrincipals(ListPrincipalsRequest)       returns (ListPrincipalsResponse)  { option (fort.v1.permission) = "identities:read"; }
  rpc ListRoles(ListRolesRequest)                 returns (ListRolesResponse)       { option (fort.v1.permission) = "identities:read"; }
  rpc ListRoleBindings(ListRoleBindingsRequest)   returns (ListRoleBindingsResponse) { option (fort.v1.permission) = "identities:read"; }      // R7
  rpc ListTokens(ListTokensRequest)               returns (ListTokensResponse)      { option (fort.v1.permission) = "identities:read"; }       // proposed
  rpc CreateServiceAccount(CreateServiceAccountRequest) returns (Principal)         { option (fort.v1.permission) = "identities:manage"; }
  rpc DeleteServiceAccount(DeleteServiceAccountRequest) returns (Principal)         { option (fort.v1.permission) = "identities:manage"; } // proposed
  rpc IssueToken(IssueTokenRequest)               returns (IssueTokenResponse)      { option (fort.v1.permission) = "identities:manage"; }
  rpc RevokeToken(RevokeTokenRequest)             returns (TokenInfo)               { option (fort.v1.permission) = "identities:manage"; }
  rpc DisablePrincipal(DisablePrincipalRequest)   returns (Principal)               { option (fort.v1.permission) = "identities:manage"; } // proposed
  rpc EnablePrincipal(EnablePrincipalRequest)     returns (Principal)               { option (fort.v1.permission) = "identities:manage"; } // proposed
  rpc LinkSlackUser(LinkSlackUserRequest)         returns (LinkSlackUserResponse)   { option (fort.v1.permission) = "authenticated"; }         // changed (§2.10)
  rpc UnlinkSlackUser(UnlinkSlackUserRequest)     returns (Principal)               { option (fort.v1.permission) = "authenticated"; }         // self, or identities:manage for others
  rpc PutRole(PutRoleRequest)                     returns (Role)                    { option (fort.v1.permission) = "roles:manage"; }
  rpc DeleteRole(DeleteRoleRequest)               returns (DeleteRoleResponse)      { option (fort.v1.permission) = "roles:manage"; }
  rpc BindRole(BindRoleRequest)                   returns (BindRoleResponse)        { option (fort.v1.permission) = "roles:manage"; }
  rpc UnbindRole(UnbindRoleRequest)               returns (Binding)                 { option (fort.v1.permission) = "roles:manage"; }
}
// SystemService (R7): rpc GetAuthConfig(GetAuthConfigRequest) returns (AuthConfig) { option (fort.v1.permission) = "none"; }

message Principal {
  string id = 1; PrincipalKind kind = 2; string display = 3;
  string oidc_issuer = 4; string oidc_subject = 5;          // users
  string name = 6;                                          // service accounts
  bool disabled = 7; bool slack_linked = 8;
  int64 created_at_ms = 9; int64 last_seen_at_ms = 10;
}
message Role { string name = 1; string description = 2; repeated string permissions = 3; bool builtin = 4; }
message Subject { oneof kind { string user_id = 1; OidcSubject oidc = 2; GroupRef group = 3; string service_account_id = 4; } }
message OidcSubject { string issuer_name = 1; string subject = 2; }
message GroupRef { string issuer_name = 1; string name = 2; }
message Binding { string id = 1; Subject subject = 2; string role = 3; string scope = 4; bool stale = 5; int64 created_at_ms = 6; string created_by = 7; }
message TokenInfo { string id = 1; string principal_id = 2; string prefix = 3; string description = 4;
                    int64 created_at_ms = 5; int64 expires_at_ms = 6; int64 revoked_at_ms = 7; int64 last_used_at_ms = 8; }
message IssueTokenRequest { string service_account_id = 1; int64 ttl_seconds = 2; string description = 3; }
message IssueTokenResponse { string token = 1; TokenInfo info = 2; }      // token returned only here, only once
message BindRoleRequest { Subject subject = 1; string role = 2; string scope = 3; }
message BindRoleResponse { Binding binding = 1; bool already_existed = 2; }
message WhoAmIResponse {
  Principal principal = 1; string via = 2; repeated GroupRef groups = 3; int64 credential_expires_at_ms = 4;
  repeated ScopedPermissions effective = 5;                  // computed through Authorizer for every permission × scope
}
message ScopedPermissions { string scope = 1; repeated string permissions = 2; }
message LinkSlackUserResponse { string code = 1; int64 expires_at_ms = 2; string instructions = 3; }
```

RPC semantics:

| RPC | Validation and behaviour | Errors |
|---|---|---|
| `WhoAmI` | returns caller, groups from the current token, effective permissions per scope (System + each project) | — |
| `ListPrincipals` | filter by kind, disabled; `page_size` default 100, max 1,000; opaque `page_token` | INVALID_ARGUMENT |
| `ListRoles` / `ListRoleBindings` / `ListTokens` | bindings filterable by subject, role, scope; tokens by principal; never returns secrets or hashes | — |
| `CreateServiceAccount` | name rules; unique | ALREADY_EXISTS, INVALID_ARGUMENT |
| `DeleteServiceAccount` | revokes tokens, deletes bindings, disables; last-admin check | NOT_FOUND, FAILED_PRECONDITION `last_admin` |
| `IssueToken` | service accounts only, enabled, ≤ 10 active; ttl 1 h – 365 d (default 90 d); RBAC-008: caller holds every permission of the target (§3.9) | FAILED_PRECONDITION `not_a_service_account`, `token_limit`, INVALID_ARGUMENT, PERMISSION_DENIED `escalation` |
| `RevokeToken` | by `token_id` or `prefix`; idempotent | NOT_FOUND |
| `DisablePrincipal` | last-admin check; evicts caches; the principal's OIDC, token and Slack paths all fail from the next request | FAILED_PRECONDITION `last_admin` |
| `EnablePrincipal` | RBAC-008: caller holds every permission of the target (§3.9) | NOT_FOUND, PERMISSION_DENIED `escalation` |
| `LinkSlackUser` | caller is an OIDC user; one active code per principal (a new call replaces the old) | FAILED_PRECONDITION `oidc_user_required` |
| `UnlinkSlackUser` | self, or `identities:manage` for another principal | PERMISSION_DENIED |
| `PutRole` | not built-in; permissions valid; RBAC-008 for added permissions | FAILED_PRECONDITION `builtin_role_immutable`, INVALID_ARGUMENT, PERMISSION_DENIED `escalation` |
| `DeleteRole` | not built-in; no bindings reference it | FAILED_PRECONDITION `builtin_role_immutable`, `role_in_use` (lists binding ids) |
| `BindRole` | subject exists (or OIDC placeholder created); role exists; scope valid; RBAC-008 | NOT_FOUND, INVALID_ARGUMENT, PERMISSION_DENIED `escalation` |
| `UnbindRole` | last-admin check | NOT_FOUND, FAILED_PRECONDITION `last_admin` |

### 2.15 Ledger entries (system stream, RBAC-006)

Kinds and payloads are defined only in the design/04 §2.3 catalogue (R52, R59): identity changes are `identity_changed` and role/binding changes `role_changed`, each with a `change` value (`principal_created`, `principal_disabled`, `principal_enabled`, `service_account_created`, `service_account_deleted`, `token_issued`, `token_revoked`, `slack_linked`, `slack_unlinked`, `bootstrap_admin_created`, `break_glass_admin_issued`; `role_put`, `role_deleted`, `binding_added`, `binding_removed`), plus `break_glass_session`, `auth_config_loaded` and `api_access_denied`. `by` is an `ActorRef` (design/15 S8); `token_issued` and `principal_enabled` record the target's role names (`target_roles`, RBAC-008); binding subjects are recorded as `SubjectRecord` with the issuer URL for OIDC subjects and groups (RBAC-010). Secrets, token hashes and peppers are never included.

Logins, refreshes and failed authentications are not ledgered (volume); they are metrics (`fort_authn_total{via,result}`) and `debug` logs without token material.

---

## 3. Behaviour

### 3.1 OIDC token validation (AUTH-001, AUTH-005)

1. Decode the header without verifying: `alg` ∈ {RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, EdDSA}; reject `none` and every `HS*` (no algorithm confusion). `typ`, if present, is `JWT` or `at+jwt`.
2. Decode claims without verifying; take `iss`; find the issuer config with `issuer == iss` (exact string). None → `UnknownIssuer`.
3. Select the key from that issuer's JWKS by `kid`; key `kty`/`alg` must match the header; if the token has no `kid`, accept only when the JWKS has exactly one signing key of that `alg`. Unknown `kid` → one forced JWKS refetch (at most one per issuer per 30 s), then `Invalid`.
4. Verify the signature (`jsonwebtoken`).
5. Claims (with `clock_skew` = s): `exp` required, `now < exp + s` (else `Expired`); `nbf` if present `nbf ≤ now + s`; `iat` required, `iat ≤ now + s`; `exp − iat ≤ max_token_lifetime`; `aud` contains `audience`, or `aud` is exactly the single value `console_client_id` (design/17's separate console web client, when the console is enabled with one); if `aud` has more than one value, `azp` is required and equals `client_id` (AUTH-005, unchanged: a multi-audience token of the console client is rejected); whenever `azp` is present it equals `client_id`, or `console_client_id` for a token accepted on the console client's audience (SPA-326); `sub` non-empty, ≤ 255 bytes.
6. Groups: `groups_claim` as an array of strings (or one string); each 1..=256 bytes; at most 200 (more → the token's groups are ignored and a `warn` is logged with the count and the cap, never a group name; Entra "groups overage" `_claim_names` is treated as no groups). Recorded in M0 (L-K3): Keycloak 26.0.8 sends every group with no overage marker, so a user in more than 200 gets none (runbook design/11 §3.13.8); Google sends no groups claim (`hd` only), so its users need per-user bindings. Still **[live]**: Entra's overage and Okta's custom groups claim (blocked, owner 2026-10-23). `required_groups` non-empty and no intersection → `GroupRequired`.
7. Principal: `IdentityRepo::find_user_by_oidc(iss, sub)`; if none, JIT create (`identity_changed{change: principal_created, via: jit}`); if a placeholder exists, it is used and `display` updated (`IdentityRepo::claim_placeholder`, once: the placeholder flag is cleared in the same write). Disabled → `Disabled`.
8. `IdentityRepo::touch_user(id, {last_seen_at, last_groups, last_groups_at})` when the groups changed or ≥ 5 min since the last write (the cached groups feed §3.6 and §3.8).

### 3.2 JWKS and discovery cache (AUTH-006)

Per issuer: fetch discovery, then `jwks_uri`, at startup (background) and every `jwks_refresh` (bounded by `Cache-Control: max-age` within [5 min, 24 h]); HTTPS with the system trust store; `http_timeout`; JWKS ≤ 64 KiB and ≤ 50 keys. On failure keep the last-good set and retry with exponential backoff (5 s → 5 min). If no successful fetch has happened for `jwks_max_stale`, the issuer's tokens are refused with `Unavailable` (fail closed) until a fetch succeeds. A key removed from the JWKS stops validating at the next successful refresh (rotation is honoured within `jwks_refresh`). The last-good JWKS is held in memory only (a restart during an IdP outage cannot validate OIDC tokens until the IdP answers; tokens and break-glass still work).

### 3.3 Local token verification

As §2.4. The pepper is loaded at startup from `token.pepper` (0600, owner `fort`, 32 bytes). An unusable pepper (wrong size, mode or owner) at any time, or a missing one while tokens exist → token authentication is disabled (`Unavailable`), OIDC and break-glass keep working, `Health` reports degraded, `error` log. If no tokens exist and the file is missing, `fortd` creates it (doc 11 normally creates it at install) atomically: a 0600 temp file beside it, flushed, linked into place without overwriting, then the directory flushed, so a crash never leaves a short pepper (SPA-344). An unusable pepper is never replaced automatically; with no tokens yet, delete it and restart `fortd`.

### 3.4 OIDC step-up (server side; APR-001, AUTH-010)

`OidcStepUp::begin(challenge, principal)` (the API has built the challenge — nonce = 32 random bytes base64url, `binding_digest`, `method = OidcDevice{issuer}`; design/03 §2.4):

1. `principal` is an enabled OIDC user of that issuer and `principal.principal == challenge.principal_id` (else `MethodUnavailable` / `NotChallenger`).
2. `POST device_authorization_endpoint` with `client_id`, `scope=openid`, the challenge `nonce`, plus `step_up_params` (default `max_age=0`) **[live]** which IdPs accept these on the device endpoint — M0: in progress (L-K1), see M0-report.
3. Keep `device_code` **in memory only**, keyed by `challenge.id` (never returned, never persisted). The API persists the challenge row (§6) with `expires_at` per APR-019 (min of the IdP's `expires_in`, `step_up.oidc.challenge_max_ttl` = 600 s, and the approval's expiry; design/03 §3.5).
4. Return `DeviceStart{…}` — doc 03 shows it with the approval summary (rendered as quoted data, APR-008).

`OidcStepUp::await_proof(challenge, principal)`:

1. Challenge unexpired and its device code held (else `Expired`).
2. Poll the token endpoint at the IdP's `interval` (`authorization_pending`/`slow_down` → keep polling; `access_denied` → `IdpDenied`; `expired_token` → `Expired`; transport failure → retry until the challenge expires, then `IdpUnavailable`).
3. On tokens: validate the ID token as §3.1 (with `aud == client_id`) and design/03 §3.6; then
   - `(iss, sub)` equals `principal` (else `SubjectMismatch`); principal enabled;
   - if the ID token has `nonce`, it equals the challenge nonce (else `NonceMismatch`); if absent, the binding rests on the server-held `device_code` (only `fortd` ever had it) — see Issues;
   - freshness per the issuer's `step_up_freshness` (design/03 §3.6 check 5): `device_code` (default) — the token was issued for this challenge's server-held device code, which only completes when the approver enters the code in their browser within the challenge lifetime; `auth_time` is recorded when present and must not be in the future (`auth_time ≤ now + skew`). `auth_time` — `auth_time` present (else `AuthTimeMissing`), `auth_time ≤ now + skew`, and `now − auth_time ≤ 120 s` (else `StaleAuthentication`).
4. Return the core `StepUpProof{challenge: Some(id), binding_digest: challenge.binding_digest, groups: from this ID token, evidence: Oidc{…, id_token_sha256}}`. All IdP tokens are dropped; nothing is stored except the proof fields.
5. After restart, a challenge whose `device_code` was lost is `Expired` (`StepUpRepo::abandon_waiting`); the human starts again.

`OidcStepUp::forget(id)` drops the device code (CancelChallenge, terminal failure, shutdown).

### 3.5 Slack step-up (APR-001)

`SlackVerifier::verify_slack(i)`, through `linked_user` (the same checks for the Stop button): `SlackLinker::resolve(team, user)` → principal or `SlackUserNotLinked`; principal enabled; a verified sign-in (`principals.last_seen_at`) within `slack_group_max_age` (else `SlackGroupsStale`, the card tells the person to run `fort login`); groups = `last_groups` only while observed (`groups_observed_at`) within `slack_group_max_age`, else none; core `StepUpProof{method: Slack, challenge: None, groups, evidence: Slack{…}}`. A time up to 60 s in the future counts as now for both fields; anything later does not. Socket Mode authenticity is established by the notifier's app-level token (doc 03/notify); doc 03 checks the card nonce, self-approval (APR-003) and `approvals:decide` with the proof's groups (APR-002).

### 3.6 Groups for non-token paths

Group bindings need groups, and only a verified IdP token carries them. API calls and OIDC step-up use the groups of the token itself. Slack decisions use `principals.last_groups`, observed from the principal's most recent verified token and no older than `slack_group_max_age` (default 7 d) [decision]. Consequence: removing someone from an IdP group takes effect on Slack approvals within `slack_group_max_age` at most, or immediately with `DisablePrincipal`.

Older or never-observed groups count as none, so only bindings made to the principal by name apply: an IdP that sends no groups claim (Google) works from Slack exactly as from the CLI (SPA-664). A Slack press also needs the principal's last verified sign-in (`last_seen_at`) within `slack_group_max_age`. Only `touch_user` writes `last_seen_at`, and only after fortd itself has verified an IdP token (signature, `iss`, `aud`, `exp`, `max_token_lifetime`); a local session, a service-account token and a Slack press never move it. So someone removed at the IdP can act from Slack for at most `slack_group_max_age` + `max_token_lifetime` (7 d + 24 h by default) after the IdP last issued them a token: their last token keeps verifying until its `exp`.

### 3.7 `Apply` per-diff authorisation (RBAC-005)

`PolicyService.Apply` computes `required_permissions` from the diff (doc 01 §3.6) and checks all of them, except that an apply that changes nothing (the bundle is the active one) and a replay of a finished request need only the one `policy:apply` that the "no change" row below names; any failure → `PERMISSION_DENIED` listing every missing `(permission, scope)`; nothing is applied.

| Change | Required |
|---|---|
| any change to a file under `projects/<p>/` (p exists) | `policy:apply` on Project p |
| `fort.yaml` changed | `policy:apply` on System |
| project added | `projects:create` on System and `policy:apply` on System |
| project removed | `projects:delete` on Project p and `policy:apply` on System |
| no change (the bundle is the one already active) | `policy:apply` on System, or on any project of the bundle; one of them is enough (decision C, M08h) |
| agent added / removed | `agents:create` / `agents:delete` on Project p |
| agent changed so its sandbox is recreated (its static intent changes, design/06 §2.6, §3.4) | `agents:create` on Project p |
| tool server added, removed or changed | `tools:manage` on Project p |

### 3.8 Last-admin protection (RBAC-007)

An **admin holder** is a non-disabled principal with a global binding to built-in `admin`, directly (user or service account), or through a global `admin` group binding for which at least one non-disabled user has that group in `last_groups` observed within `last_admin_group_seen_within` (default 30 d) [decision]. `UnbindRole`, `DeleteServiceAccount`, `DisablePrincipal` and `PutRole`/`DeleteRole` (cannot affect `admin`, which is immutable) compute the holder set before and after; if after = ∅ → `FAILED_PRECONDITION last_admin`. Break-glass is not a holder and is always available as recovery. The check and the write run under the identity write lock (§3.10), so two concurrent unbinds cannot both pass.

### 3.9 Anti-escalation (RBAC-008)

`BindRole{role, scope}` requires the caller to hold every permission of `role` at `scope` (checked through the Authorizer; at a project scope these are the role's project-applicable permissions, the only ones the binding grants, RBAC-009, and the same holds for the per-scope permissions of `IssueToken`/`EnablePrincipal` below), unless the caller holds `system:admin` globally or is break-glass. `PutRole` on an existing custom role requires the caller to hold, globally, every permission being added. `roles:manage` alone therefore cannot mint permissions its holder lacks.

The same guard covers the two identity RPCs that hand out a principal's existing power (R64): `IssueToken{service_account_id}` and `EnablePrincipal{principal_id}` compute the target's effective permissions per scope (its direct bindings, plus for a user the group bindings matching its cached `last_groups`) and require the caller to hold each of them at that scope through the Authorizer, unless the caller holds `system:admin` globally or is break-glass. Otherwise `PERMISSION_DENIED escalation`, nothing written. `identities:manage` alone therefore cannot mint a token for `bootstrap-admin` or a CI account bound to `operator`/`admin`, nor re-enable a disabled admin. Both are implemented in `fort-authz/src/guards.rs` with `BindRole`'s check, and the `identity_changed` entry records the target's role names (`target_roles`, design/04 §2.3) so the ledger shows the privilege level minted. While a rebuild has failed (`Health` degraded), the stored roles may differ from the active set, so these two RPCs are refused for every caller who is not exempt.

### 3.10 Identity writes and the ledger

All identity mutations in `fort-authz` are serialised by one in-process async mutex (single daemon; the admin socket is served by the same process). Each mutation:

1. validate → 2. business checks (last-admin, escalation) → 3. one `IdentityRepo` unit-of-work method that writes the change **and** its `system` ledger record into the state database's ledger outbox in the same transaction → 4. evict authn caches if needed → 5. rebuild `AuthzIr` from `IdentityRepo::authz_snapshot`, `load_authz`, swap → return. The evictions come first, so a slow or failed rebuild never delays a revocation (AUTH-007).

The ledger writer (doc 04) drains the outbox into `ledger.db` in order, idempotently by outbox id. If the outbox backlog exceeds 1,000 records or its oldest record is older than 60 s, identity mutations are refused with `UNAVAILABLE ledger_backlog` (no unrecorded changes accumulate). If step 5 fails (compiler bug), the previous `LoadedAuthz` stays active, an `error` is logged and `Health` reports degraded (`fort_degraded{reason="authz_rebuild"}`, design/06 §3.16; `fort doctor` D17); the stored change stands and is recorded (RBAC-012 requires the rebuild to be atomic and never partially applied).

---

## 4. Failure modes

| Failure | Behaviour | Why |
|---|---|---|
| IdP unreachable (running daemon) | OIDC bearer tokens keep validating with the cached JWKS until each token's `exp`, up to `jwks_max_stale`; refresh fails, so people must `fort login` again once the IdP is back; OIDC step-up fails (`IdpUnavailable`); Slack approvals keep working; tokens and break-glass unaffected | JWT validation is local and stateless; an IdP outage must not lock operators out of the stop switch mid-incident. Exposure is bounded by token lifetime (`max_token_lifetime`, typically 1 h) [decision] |
| IdP unreachable at daemon start | OIDC calls → `UNAVAILABLE authn_unavailable` until JWKS fetched; tokens, break-glass work | no keys to verify with; fail closed |
| JWKS rotation | unknown `kid` → one refetch (≤ 1 per 30 s); removed keys stop validating at the next refresh | |
| IdP revokes or disables a user | not visible until token `exp`; use `DisablePrincipal` for immediate effect | no introspection in v0 |
| Clock skew | `clock_skew` (60 s) applied to `exp`, `nbf`, `iat`, `auth_time`-future; tokens outside → `Expired`/`Invalid`; `Health` reports daemon time for diagnosis | |
| Token claims malformed / groups claim wrong type | `Invalid` / groups ignored with `warn` | |
| state.db unavailable | token verification (needs lookup) and JIT creation fail → `UNAVAILABLE`; cached verified tokens keep working for ≤ 300 s; identity mutations fail | fail closed |
| Ledger outbox backlog | identity mutations `UNAVAILABLE ledger_backlog`; reads and authentication unaffected | RBAC-006 |
| Pepper missing/corrupt | token auth disabled (`Unavailable`); OIDC and break-glass work | |
| argon2 overload / brute force | ≤ 4 concurrent verifications; per-peer failed-auth limit → `RESOURCE_EXHAUSTED` for 60 s | |
| Authz load failure | all API calls denied except break-glass (hard-coded) | repair path |
| Cedar authorize error | deny + `error` log | RBAC-002 |
| Admin socket peer not allowed | connection closed, `warn` log | AUTH-004 |
| `/proc/<pid>/status` unreadable for a socket peer that is neither uid 0 nor in group `fort` by its primary gid | rejected | fail closed |
| Slack link code brute force | 8 chars base32 (40 bits), 10 min; 5 wrong codes per Slack account in 10 min lock it for 10 min, burning any code it sends while locked | |
| CLI credential file too permissive | CLI refuses to use it | AUTH-008 |
| Device flow `expired_token` / `access_denied` | CLI/step-up stops with a clear message | |

---

## 5. Configuration

All keys in §2.2. Defaults and ranges are repeated here for completeness:

| Key | Type | Default | Range |
|---|---|---|---|
| `auth.clock_skew` | duration | `60s` | 0–300 s |
| `auth.max_token_lifetime` | duration | `24h` | 5 min – 7 d |
| `auth.failed_auth_limit` | int | `30` | 5–1,000 per min |
| `auth.slack_group_max_age` | duration | `7d` | 1 h – 30 d |
| `auth.last_admin_group_seen_within` | duration | `30d` | 1 d – 365 d |
| `auth.oidc.issuers[]` | table array | `[]` | ≤ 4 |
| `…issuers[].audience` | string | = `client_id` | |
| `…issuers[].bearer` | enum | `id_token` | `id_token`, `access_token` |
| `…issuers[].groups_claim` | string | `groups` | 1–64 chars |
| `…issuers[].display_claim` | string | `email` | |
| `…issuers[].scopes` | list | `["openid","profile","email","offline_access"]` | must contain `openid` |
| `…issuers[].required_groups` | list | `[]` | ≤ 32 |
| `…issuers[].step_up_params` | table | `{max_age = "0"}` | string values |
| `…issuers[].step_up_client_id` | string | unset: `step_up.oidc.client_id` for the default issuer, else this issuer's `client_id` | non-empty; this issuer's step-up device client (design/03 §3.5, SPA-326) |
| `…issuers[].step_up_client_secret_path` | path | unset | absolute; 0600; this issuer's step-up client secret, sent only to its own token endpoint; unset: the global `step_up.oidc.client_secret_path` if this issuer's step-up client is the global one, else none (design/03, SPA-456) |
| `…issuers[].step_up_freshness` | enum | `device_code` | `device_code` \| `auth_time` (owner decision 2026-10-23) |
| `…issuers[].jwks_refresh` | duration | `15m` | 5 min – 24 h |
| `…issuers[].jwks_max_stale` | duration | `24h` | 1 min – 7 d, ≥ 4 × `http_timeout` |
| `…issuers[].http_timeout` | duration | `10s` | 1–30 s |
| `…issuers[].allow_insecure_http` | bool | `false` | loopback issuers only |

Constants (not configurable): token format and argon2 parameters (§2.4), token TTL bounds, 10 active tokens per service account, cache sizes, step-up challenge lifetime per APR-019 (design/03 owns `step_up.oidc.challenge_max_ttl`, default 600 s) and `auth_time` ≤ 120 s (APR-001), Slack link code 10 min / 5 wrong codes per Slack account.

---

## 6. Storage

**Authoritative schema: design/15** (every table and column). This component never contains SQL (ARC-009). Required repository methods (trait owned by `fort-store`; every method returns `fort-core` types; unit-of-work methods take the ledger record and write it to the outbox in the same transaction):

```rust
#[async_trait]
pub trait IdentityRepo: Send + Sync {
    // principals
    async fn get_principal(&self, id: &PrincipalId) -> Result<Option<Principal>, StoreError>;
    async fn find_user_by_oidc(&self, iss: &IssuerUrl, sub: &str) -> Result<Option<Principal>, StoreError>;
    async fn find_by_slack(&self, team: &SlackTeamId, user: &SlackUserId) -> Result<Option<Principal>, StoreError>;
    async fn list_principals(&self, f: &PrincipalFilter, page: Page) -> Result<PageOf<Principal>, StoreError>;
    async fn create_user(&self, u: &NewUser, rec: SystemRecord) -> Result<Principal, StoreError>;          // JIT or placeholder
    async fn touch_user(&self, id: &PrincipalId, seen: &UserSeen) -> Result<(), StoreError>;              // no ledger
    async fn claim_placeholder(&self, id: &PrincipalId, display: &str) -> Result<bool, StoreError>;       // no ledger; true once
    async fn create_service_account(&self, sa: &NewServiceAccount, rec: SystemRecord) -> Result<Principal, StoreError>;
    async fn delete_service_account(&self, id: &PrincipalId, rec: SystemRecord) -> Result<DeletedServiceAccount, StoreError>;
    async fn set_disabled(&self, id: &PrincipalId, disabled: bool, at: TimestampMs, rec: SystemRecord) -> Result<(), StoreError>;   // design/15 §2.5.3 signature
    // tokens
    async fn insert_token(&self, t: &NewToken, rec: SystemRecord) -> Result<TokenInfo, StoreError>;      // PrefixTaken on collision
    async fn find_token_by_prefix(&self, p: &TokenPrefix) -> Result<Option<StoredToken>, StoreError>;
    async fn list_tokens(&self, principal: Option<&PrincipalId>, page: Page) -> Result<PageOf<TokenInfo>, StoreError>;
    async fn count_active_tokens(&self, principal: &PrincipalId, now: TimestampMs) -> Result<u32, StoreError>;
    async fn revoke_token(&self, id: &TokenId, at: TimestampMs, rec: SystemRecord) -> Result<TokenInfo, StoreError>;
    async fn touch_token(&self, id: &TokenId, at: TimestampMs) -> Result<(), StoreError>;
    // roles and bindings
    async fn list_roles(&self) -> Result<Vec<Role>, StoreError>;
    async fn put_role(&self, r: &Role, rec: SystemRecord) -> Result<(), StoreError>;
    async fn delete_role(&self, name: &RoleName, rec: SystemRecord) -> Result<(), StoreError>;           // RoleInUse
    async fn list_bindings(&self, f: &BindingFilter) -> Result<Vec<Binding>, StoreError>;
    async fn insert_binding(&self, b: &NewBinding, rec: SystemRecord) -> Result<BindOutcome, StoreError>; // Created | Existing
    async fn delete_binding(&self, id: &BindingId, rec: SystemRecord) -> Result<Binding, StoreError>;
    async fn authz_snapshot(&self) -> Result<AuthzSnapshot, StoreError>;     // roles + bindings + project ids + revision
    async fn admin_holders(&self, group_seen_after: TimestampMs) -> Result<AdminHolders, StoreError>;
    // Slack
    async fn link_slack(&self, id: &PrincipalId, team: &SlackTeamId, user: &SlackUserId, rec: SystemRecord) -> Result<(), StoreError>; // SlackTaken
    async fn unlink_slack(&self, id: &PrincipalId, rec: SystemRecord) -> Result<(), StoreError>;
}
// Step-up challenges: StepUpRepo::{insert_challenge, get_challenge} here; consumption is part of
// doc 03's ApprovalRepo::decide_and_grant unit of work (APR-006).
```

Columns proposed for doc 15 (beyond architecture §E; every table has `org_id TEXT NOT NULL DEFAULT 'default'`, timestamps INTEGER ms UTC, ids ULID TEXT):

- `principals`: `name` (service accounts, UNIQUE per org where kind = service_account), `slack_team_id`, `disabled_at`, `created_at`, `created_by`, `last_seen_at`, `last_groups_json`, `last_groups_at`, `placeholder` (bool); UNIQUE `(oidc_iss, oidc_sub)`, UNIQUE `(slack_team_id, slack_user_id)`.
- `tokens`: `description`, `created_by`, `last_used_at`, `pepper_id`; UNIQUE `prefix`; index `(principal_id)`.
- `roles`: `description`, `created_at`, `updated_at`; built-ins seeded by migration with `builtin = 1`.
- `role_bindings`: `created_by`, `created_at`; UNIQUE `(subject_kind, subject_ref, role, scope)`; FK `role → roles.name`.
- `step_up_challenges`: `method`, `issuer`, `binding_digest`, `grant_hash`, `grant_scope` (never `device_code`).
- a `ledger_outbox` table in `state.db` (`id`, `stream_id`, `kind`, `payload_version`, `payload_json`, `created_at`) drained by doc 04.

Module layout (each file ≤ 400 counted lines, ARC-008):

```
crates/fort-authn/src/
  lib.rs                      re-exports
  config.rs                   [auth] parsing and validation
  principal.rs                Authenticator impl (§2.8)
  oidc/{discovery,jwks,validate,groups}.rs
  tokens/{format,hash,verify,cache}.rs
  stepup/{types,oidc,slack}.rs
  slack_link.rs
  peercred.rs                 SO_PEERCRED / LOCAL_PEERCRED + /proc groups
  ratelimit.rs
  client/{device,credstore,refresh}.rs    used by bins/fort (ARC-004: no logic in bins)
crates/fort-authz/src/
  lib.rs
  catalogue.rs                Permission metadata, built-in roles
  targets.rs                  RPC → (permission, target) map, AnyProject
  authorizer.rs               Authorizer (§2.13)
  apply_diff.rs               §3.7
  guards.rs                   last-admin (§3.8), escalation (§3.9)
  service/{principals,tokens,roles,bindings,slack}.rs   IdentityService logic (tonic glue lives in fort-api)
  records.rs                  SystemRecord (= core::ledger::LedgerDraft, R78) builders (§2.15)
```

---

## 7. Test vectors and acceptance tests

The fake IdP in `fort-testkit` issues signed tokens with arbitrary claims, serves discovery/JWKS/device endpoints, can rotate keys, go offline, and omit `nonce`/`auth_time`.

### 7.1 OIDC validation (skew 60 s, lifetime 24 h)

| ID | Token | Expected | Contract |
|---|---|---|---|
| A-01 | valid RS256, correct iss/aud/sub/groups | Caller with groups | AUTH-001 |
| A-02 | `exp = now − 59 s` / `now − 61 s` | accept / `token_expired` | AUTH-005 |
| A-03 | `iat = now + 61 s` | `token_invalid` | AUTH-005 |
| A-04 | `alg: none`; `HS256` signed with the RSA public key bytes | `token_invalid` ×2 | AUTH-005 |
| A-05 | unknown `kid` (key rotated at IdP) | one JWKS refetch, then accept | AUTH-006 |
| A-06 | unknown `kid`, IdP returns the old JWKS | `token_invalid`; second token within 30 s causes no refetch | AUTH-006 |
| A-07 | `iss` not configured / trailing-slash variant | `token_invalid` | AUTH-001 |
| A-08 | `aud` = other client | `token_invalid` | AUTH-001 |
| A-09 | `aud = [fort, other]`, no `azp` / `azp = fort` | invalid / accept | AUTH-005 |
| A-10 | `exp − iat = 25 h` | `token_invalid` | AUTH-005 |
| A-11 | groups as string `"sre"`; as 201-element array; as number | `[sre]`; no groups + warn; no groups + warn | AUTH-001 |
| A-12 | IdP offline 23 h, valid token | accept; at 24 h + 1 s since last fetch → `authn_unavailable` | AUTH-006 |
| A-13 | disabled principal with valid token | `token_invalid` | AUTH-012 |
| A-14 | `required_groups = [fort-users]`, token lacks it | `required_group_missing` | AUTH-001 |
| A-15 | first login creates principal; second does not; `identity_changed{change: principal_created}` ledgered once | | RBAC-006 |

### 7.2 Local tokens

| ID | Input | Expected | Contract |
|---|---|---|---|
| T-01 | issued token | 71 chars, matches regex; response contains it; `ListTokens` never does | AUTH-002, API-002 |
| T-02 | stored row | PHC argon2id string, salt unique, no plaintext anywhere in state.db (scan) | AUTH-002 |
| T-03 | `arc_pat_` + bad length/charset | `token_invalid` (indistinguishable, AUTH-007) | AUTH-007 |
| T-04 | unknown prefix | `token_invalid`, argon2 not invoked (counter) | AUTH-007 |
| T-05 | right prefix, wrong secret | `token_invalid` | AUTH-007 |
| T-06 | revoked; expired; owner disabled | `token_invalid` ×3 | AUTH-002, AUTH-012 |
| T-07 | token used (cached), then `RevokeToken`, then used | second use `token_invalid` (cache evicted before RPC returned) | AUTH-007 |
| T-08 | pepper replaced | all existing tokens invalid | AUTH-002 |
| T-09 | `IssueToken` for a user / 11th active token | `not_a_service_account` / `token_limit` | AUTH-002 |
| T-10 | 50 concurrent bad tokens with a valid prefix | ≤ 4 argon2 at once; peer locked after 30 failures | AUTH-007 |

### 7.3 Step-up (APR-001 via AUTH-010)

| ID | Scenario | Expected |
|---|---|---|
| S-01 | challenger completes; `auth_time = now − 30 s`; nonce echoed | `await_proof` returns a `StepUpProof`, proof digest = binding digest |
| S-02 | `step_up_freshness = auth_time`, `auth_time = now − 121 s` | `StaleAuthentication` |
| S-03 | `step_up_freshness = auth_time`, `auth_time` missing | `AuthTimeMissing` |
| S-03a | `step_up_freshness = device_code` (default), `auth_time` missing (Google) or `now − 3600 s` (SSO reuse), challenge unexpired | `StepUpProof`; `auth_time` recorded when present |
| S-03b | `step_up_freshness = device_code`, `auth_time = now + 60 s` | rejected (future `auth_time`) |
| S-04 | different user signs in at the IdP | `SubjectMismatch` |
| S-05 | nonce echoed but different | `NonceMismatch` |
| S-06 | `begin` for a principal that is not the challenge's `principal_id` | `NotChallenger` |
| S-07 | challenge past its APR-019 expiry (`challenge_max_ttl` 600 s + 1 s, or the approval expired first) | `Expired` |
| S-08 | consume twice (doc 03 tx) | second → `AlreadyConsumed` |
| S-09 | a proof obtained for `approve` applied to a `deny` decision, or for `once` applied to `run` | `BindingMismatch` |
| S-10 | service account `BeginDecision` | `MethodUnavailable` |
| S-11 | Slack press by unlinked user / linked, signed in 8 d ago / signed in now, groups 8 d old or never observed (no groups claim) | `SlackUserNotLinked` / `SlackGroupsStale` / accepted with no groups (by-name bindings only) |
| S-12 | daemon restart between `begin` and `await_proof` | `Expired` (device_code not persisted) |

### 7.4 RBAC matrix (RBAC-002, -004, -009, -010; principals × permission × resource → expected)

Fixture: projects `sre` (P1), `support` (P2); issuer `corp` = `https://login.acme.com/realms/acme`, issuer `other` = `https://idp.other.example`; custom role `ledger-auditor` = {`ledger:read`, `ledger:export`}.

| Principal | Bindings / groups |
|---|---|
| alice (user) | groups `corp:sre-oncall`; binding group `corp:sre-oncall` → approver @ P1 |
| bob (user) | binding user bob → operator @ global |
| carol (user) | groups `corp:support`; binding group `corp:support` → viewer @ P2 |
| ci (SA) | binding → operator @ P1 |
| boot (SA) | binding → admin @ global |
| dave (user, disabled) | groups `corp:sre-oncall` |
| erin (user) | no groups, no bindings |
| frank (user, issuer `other`) | groups `other:sre-oncall` |
| gina (user) | groups `corp:audit`; binding group `corp:audit` → ledger-auditor @ global |
| henry (user) | binding → viewer @ global |
| bg | break-glass |

| # | Principal | Permission | Resource | Expected |
|---|---|---|---|---|
| 1 | alice | approvals:decide | P1 | allow |
| 2 | alice | approvals:decide | P2 | deny (RBAC-004) |
| 3 | alice | agents:stop | P1 | deny |
| 4 | alice | policy:read | P1 | deny (approver lacks it) |
| 5 | bob | agents:create | P2 | allow (global) |
| 6 | bob | ledger:export | P1 | deny |
| 7 | bob | roles:manage | System | deny |
| 8 | bob | system:admin | System | deny |
| 9 | bob | policy:apply | System | allow |
| 10 | carol | agents:read | P2 | allow |
| 11 | carol | agents:read | P1 | deny |
| 12 | carol | identities:read | System | deny (RBAC-009) |
| 13 | ci | policy:apply | P1 | allow |
| 14 | ci | policy:apply | System | deny |
| 15 | ci | approvals:decide | P1 | allow (authz) — `BeginDecision` then fails `MethodUnavailable` |
| 16 | boot | roles:manage | System | allow |
| 17 | dave | approvals:read | P1 | deny (AUTH-012, before Cedar) |
| 18 | erin | agents:read | P1 | deny (RBAC-002 default deny) |
| 19 | erin | WhoAmI | — | allow (authenticated) |
| 20 | frank | approvals:read | P1 | deny (RBAC-010) |
| 21 | gina | ledger:export | System | allow |
| 22 | gina | ledger:export | P1 | allow (global covers projects) |
| 23 | gina | agents:read | P1 | deny |
| 24 | henry | identities:read | System | allow |
| 25 | henry | identities:manage | System | deny |
| 26 | henry | providers:read | P2 | allow |
| 27 | bg | system:admin | System | allow |
| 28 | bg | `BeginDecision` | P1 | `MethodUnavailable` (no step-up method, APR-001) |

Plus:

| ID | Test | Contract |
|---|---|---|
| R-01 | built-in roles equal §2.11 exactly; `PutRole admin`/`DeleteRole viewer` → `builtin_role_immutable` | RBAC-001 |
| R-02 | differential proptest: random roles/bindings/groups/requests; Cedar `authorize` equals a set-logic reference (allowed ⇔ ∃ binding whose subject matches, role ∋ permission, and scope = global or scope = project of resource) | RBAC-002 |
| R-03 | every RPC in `proto/fort/v1` has a permission option parsing to a catalogue value, `authenticated`, `none` or `step_up` (build fails otherwise) | RBAC-003 |
| R-04 | `Apply` vectors: add agent to P1 as ci (operator @ P1) → allow; add project as ci → `PERMISSION_DENIED [projects:create@global, policy:apply@global]`; change tool server as approver → denied | RBAC-005 |
| R-05 | each mutation produces exactly one matching `system` entry; duplicate `BindRole` produces none; outbox backlog > 1,000 → `ledger_backlog` | RBAC-006 |
| R-06 | sole direct admin `UnbindRole`/`DisablePrincipal`/`DeleteServiceAccount` → `last_admin`; with a group admin binding whose group was seen 2 d ago → allowed; seen 31 d ago → `last_admin`; two concurrent unbinds of two admins → exactly one succeeds | RBAC-007 |
| R-07 | operator with `roles:manage` custom role binds `admin` @ global → `escalation`; binds `viewer` @ P1 → allowed; boot binds anything → allowed | RBAC-008 |
| R-07b | custom `identity-admin` role (`identities:*` only): `IssueToken{bootstrap-admin}` → `escalation`; `IssueToken` for a service account bound only to `viewer` @ P1 when the caller also holds `viewer` @ P1 → allowed; `EnablePrincipal` of a disabled `admin` → `escalation`; `system:admin` caller → allowed for all; the allowed `token_issued` entry lists `target_roles` | RBAC-008 |
| R-08 | `PutRole{permissions: [agents:*, nope:read]}` → `INVALID_ARGUMENT nope:read`; `agents:*` expanded to five | RBAC-011 |
| R-09 | inject an authz rebuild failure → previous policy stays active, `Health` degraded | RBAC-012 |
| AS-01 | admin socket: uid 0 → accepted; uid 1000 with supplementary group `fort` → accepted; uid 1000 without → closed; session ledgered | AUTH-004, AUTH-013 |
| CL-01 | credential file mode 0644 → CLI refuses; 0600 → used; CA fingerprint changed → refused without `--reset-trust` | AUTH-008, AUTH-003 |
| BS-01 | `fort up` on fresh VM: token file 0600 owned by `$SUDO_UID`; journald and stdout contain no `arc_pat_`; re-run issues nothing; `--reissue-bootstrap-token` revokes the old one | AUTH-009 |
| SL-01 | link: begin as alice, complete from Slack U1 → linked; same Slack user for bob → `SlackTaken`; wrong code ×5 from one Slack account → that account locked 10 min, and a code it sends is burned; admin cannot call `LinkSlackUser` on bob's behalf | AUTH-011 |

---

## 8. Contracts

Implements: **AUTH-001 … AUTH-004**, **RBAC-001 … RBAC-007**; provides the step-up proof for **APR-001** and the scope check for **APR-002**; contributes to **API-001**, **API-002**, **SEC-001**, **SEC-002**, **STP-004**, **ARC-004**, **ARC-008**, **ARC-009**.

New IDs (adopted in CONTRACTS.md):

- **AUTH-005** — OIDC validation rejects `alg: none` and HMAC algorithms, requires `exp` and `iat`, applies a clock skew of at most the configured value (default 60 s), rejects tokens whose lifetime exceeds `max_token_lifetime`, and requires `azp == client_id` when `aud` has several values. *Test:* A-02…A-10.
- **AUTH-006** — An unknown `kid` triggers at most one JWKS refetch per issuer per 30 s; the last-good JWKS is used for at most `jwks_max_stale`, after which that issuer's tokens are refused. *Test:* A-05, A-06, A-12.
- **AUTH-007** — Every local-token failure (malformed, unknown prefix, wrong secret, revoked, expired, disabled owner) is indistinguishable to the caller; unknown prefixes never run argon2; a revocation is effective for every subsequent request before `RevokeToken` returns. *Test:* T-03…T-07, T-10.
- **AUTH-008** — The CLI stores credentials only in files of mode 0600 inside a 0700 directory owned by the user, and refuses to read credential files with broader permissions. *Test:* CL-01.
- **AUTH-009** — The bootstrap admin token is never written to stdout, stderr or the journal; it is delivered only in a 0600 file owned by the invoking user and expires within 24 h. *Test:* BS-01.
- **AUTH-010** — A step-up proof is valid only if its challenge was created for the same `{approval_id, grant_hash, decision, grant_scope, principal}`, any echoed nonce matches, and the challenge is unexpired (APR-019) and unconsumed. For OIDC proofs, the IdP subject maps to that principal, freshness holds per the issuer's `step_up_freshness` (`device_code` default: completion of this challenge's device code; `auth_time`: at most 120 s old at verification), and the device code is never persisted. A local proof additionally requires the same local principal's active session, fresh password verification after challenge creation, matching credential epoch, exact Origin and CSRF, and an unexpired, unconsumed server-held challenge; no local proof satisfies an OIDC requirement. *Test:* S-01…S-12; M25c local confirmation tests.
- **AUTH-011** — A Slack identity is linked only by the principal themselves (authenticated with OIDC) plus a one-time code sent from that Slack account; a Slack user maps to at most one principal and vice versa. *Test:* SL-01.
- **AUTH-012** — A disabled principal is refused on every path (OIDC, local token, Slack, step-up, local password, setup session and local confirmation) before authorisation. *Test:* A-13, T-06, matrix #17.
- **AUTH-013** — Every admin-socket connection is recorded in the `system` ledger stream as `break_glass_session` with the peer uid and pid, and every mutation made through it is recorded with `by = "break-glass:<uid>"`; the pid is on the connection entry. *Test:* AS-01.
- **RBAC-008** — `BindRole` requires the caller to hold every permission of the role at the binding's scope; `PutRole` requires the caller to hold globally every permission it adds; `IssueToken` and `EnablePrincipal` require the caller to hold, at each scope, every permission the target principal holds there through its bindings (direct bindings, plus for users the group bindings matching its last-seen groups) — unless the caller holds `system:admin` globally or is break-glass. *Test:* R-07, R-07b.
- **RBAC-009** — The permissions `projects:create`, `identities:read`, `identities:manage`, `roles:manage`, `system:read` and `system:admin` are global-only and are never granted by a project-scoped binding. *Test:* matrix #12.
- **RBAC-010** — Group bindings match only groups asserted by a verified token (or proof) from the same issuer; groups are keyed by issuer URL and name. *Test:* matrix #20.
- **RBAC-011** — Custom roles contain only catalogue permissions, cannot reuse built-in names, and cannot be deleted while bound. *Test:* R-08.
- **RBAC-012** — The authorisation policy set is rebuilt and swapped atomically after every identity change; a failed rebuild leaves the previous set active. *Test:* R-09.

---

## 9. Open items

**[live]**

1. Whether target IdPs (Entra ID, Okta, Keycloak, Google, Auth0) accept `nonce` and `max_age` / `prompt=login` on the **device authorization** endpoint, and return `auth_time` and echo `nonce` in device-flow ID tokens. If an IdP cannot force fresh authentication there, APR-001's `auth_time ≤ 120 s` cannot be met for it (see Issues). — M0 (L-K1): Keycloak and Google do not force re-authentication on the device endpoint → freshness per issuer (`step_up_freshness`, owner decision 2026-10-23, design/03 §3.6); Okta, Entra ID and Auth0 accepted as blocked by the owner 2026-10-23 (verify before supporting them; M05e, M07a1, M07a2, M07c, M07f, M20b).
2. Whether IdPs return a new ID token on refresh (`bearer = "id_token"`); if not, sessions last one token lifetime. — M0 (L-K2): confirmed for Keycloak and Google; Okta, Entra ID and Auth0 accepted as blocked by the owner 2026-10-23 (verify before supporting them; M05e, M07a1, M07a2, M07c, M07f, M20b).
3. Group claim behaviour per IdP (Entra overage, Okta custom claim, Google has none). — M0 (L-K3): Keycloak sends full `groups` (250 tested, no overage); Google sends none; Okta, Entra ID and Auth0 accepted as blocked by the owner 2026-10-23 (verify before supporting them; M05e, M07a1, M07a2, M07c, M07f, M20b).
4. Cedar 4.14: building per-request `Entities` merged with static ones cheaply; strict validation of `principal is BreakGlass` with unconstrained action/resource. → resolved (M0: L-L1, §2.13).
5. tonic serving the same services over UDS with peer credentials available to the authn layer. → resolved (M0: L-L3, §2.7).

**[decision]** (recommendation stated)

1. Bearer = ID token by default (`bearer = "id_token"`) — recommended: every OIDC IdP issues it as a JWT with a predictable `aud`; access tokens are opaque at some IdPs.
2. IdP outage: existing sessions keep working until token expiry — recommended (see §4).
3. Self-service Slack linking (`LinkSlackUser` = `authenticated`, two-sided proof) instead of `identities:manage` — strongly recommended.
4. Slack decisions use cached groups ≤ 7 d — recommended.
5. Group admin bindings count for last-admin protection only with a member seen within 30 d — recommended.
6. No binding by email — recommended.
7. Local tokens only for service accounts — recommended (SPEC §3.9 wording).
8. Bootstrap admin is a service account `bootstrap-admin` with a 24 h token in the invoking user's credential file — recommended.
9. Identity changes recorded via a state.db outbox drained into the ledger — recommended (gives one transaction for change + record, which two SQLite files cannot).

---

## 10. Issues for the lead

1. **API-001 needs an unauthenticated `SystemService.GetAuthConfig`**: the CLI needs issuer URL and client id before it holds any credential. → resolved: R7 (`SystemService.GetAuthConfig`, permission `none`; API-001 amended).
2. **`LinkSlackUser` permission**: architecture §D puts it under `identities:manage`; that lets an admin link their own Slack account to a colleague's principal and approve as them (defeats APR-003). Recommend `authenticated` + two-sided proof (AUTH-011), with `UnlinkSlackUser` for admins. → resolved: RESOLUTIONS (LinkSlackUser requires proof from both sides); AUTH-011.
3. **Missing `IdentityService` RPCs**: `ListBindings`, `ListTokens`, `DeleteServiceAccount`, `DisablePrincipal`, `EnablePrincipal`, `UnlinkSlackUser`. Without `DisablePrincipal` there is no way to cut off a person faster than their token lifetime. → resolved: R7 (named `ListRoleBindings` in design/06).
4. **STP-004 vs §D**: STP-004 says "`agents:stop` may stop but not release a global stop", implying `agents:stop` can trigger a global stop; §D requires `system:admin` for `StopAll`. This doc follows §D; STP-004's wording should be fixed by doc 03. → resolved: R8 (`StopAll` = `agents:stop` at global scope; `ReleaseAgent`/`ReleaseAll` = `system:admin`); §2.11 updated.
5. **`PolicyEngine` needs `load_authz`** (architecture §C lists only `authorize`); proposed in doc 01 §2.9. → resolved: architecture §C (`load_authz`, `export`).
6. **APR-001 and the device flow**: `auth_time ≤ 120 s` requires the IdP to force re-authentication on the device endpoint, which is not standard in RFC 8628. If M0 shows major IdPs cannot, the owner must choose between (a) accepting the device-code confirmation itself as the fresh human act (the code is entered in a browser session of the approver) or (b) documenting unsupported IdPs. Similarly "matching nonce": the binding is guaranteed by the server-held device code; an echoed nonce is checked when present. → resolved: APR-001 amended (binding by device-code custody, echoed nonce checked). IdPs that cannot force re-authentication on the device endpoint fail with `stale_auth`; → M0 (L-K1): Keycloak (default) and Google cannot force re-authentication on the device endpoint and Google sends no `auth_time`. **Owner decision 2026-10-23: per-issuer `step_up_freshness`**, default `device_code` (option a: the code entry is the fresh human act), `auth_time` (strict) for IdPs configured to force re-authentication.
7. **APR-002 for Slack decisions** relies on cached groups; APR-002's text ("at decision time") should say how groups are known on the Slack path (§3.6). → unchanged: §3.6 states how groups are known on the Slack path.
8. **Cross-database atomicity**: RBAC-006 (and APR-006) want the change and its ledger entry together, but `state.db` and `ledger.db` are separate SQLite files, and SQLite in WAL mode does not commit attached databases atomically. This doc proposes a `ledger_outbox` table in `state.db` drained by doc 04; doc 04/15 must confirm. → resolved: R4 (outbox; RBAC-006 amended; LED-017).
9. **RBAC-007 with group admins**: group membership is only known from tokens, so "last principal holding admin" needs a definition; this doc counts group bindings with a recently seen member (§3.8). → kept as designed (§3.8).
10. **Global-only permissions and resource kinds** (§2.11) should be stated in architecture §D, along with the scope of `PolicyService.Validate/Diff/GetActive` (System, or a single project) and that `providers:*` are project-scoped. → resolved: architecture §D notes global-only permissions (RBAC-009).
11. **Table columns**: `principals`, `tokens`, `roles`, `role_bindings` and `step_up_challenges` need the columns in §6 (doc 15). → resolved: design/15 is authoritative.
12. **RBAC-003 option values** need the special values `authenticated`, `none` and `step_up` defined in the proto option and the codegen check. → resolved: R7/R45; RBAC-003 amended (`step_up` reserved).
