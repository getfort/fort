# 18 — Optional local accounts and first browser sign-in

Status: **adopted design, 2026-11-13; feature SPA-526 incomplete**.
The [owner's decision on PR #332](https://github.com/spawningpool/fort/pull/332#issuecomment-6848682451)
adopted the exact contract amendments in §7; planning/adoption SPA-529 merged as
`cf57b3c8fa4555b6588ec3a9e131027b12997d3d`. RESOLUTIONS R119 records that source.
M25a adopts those rules and supplies shared vocabulary and storage foundations;
it supplies no usable local sign-in, session provider, confirmation route,
installer action or cloud delivery. M25b adds local password sign-in, setup,
password change, local console sessions and the console's verified API entry;
M25c adds the fresh-password confirmation of approvals (§4: the local `BeginDecision`, the
confirmation page and its POST); M25d–M25e implement the remaining paths in order under their
own review gates. The workflow and API descriptions below are the adopted
target, not a claim that the feature has shipped. OIDC-only installations retain
their existing behaviour. Passkeys, MFA, SMTP and an external identity-provider
container are not required.

## 1. Smallest coherent product

An operator explicitly enables `[auth.local] enabled = true`. The installer writes
one initial administrator username and random temporary password into a protected
file. The operator opens the console, enters those values, and chooses a permanent
password before Fort permits any normal API operation. Subsequent sign-ins use
that password. External OIDC remains available alongside local sign-in when
configured; an OIDC-only install behaves as before. With local disabled, startup
neither provisions accounts nor loads local credentials or local sessions, and all
local routes refuse. Enabling a console still follows its existing explicit
configuration; this feature does not expose a new public port automatically.

AWS/GCP customer Terraform launches support this mode without issuer, client,
admin-group or OIDC-subject inputs; existing OIDC launch mode remains available.
Local people use the browser. The CLI/MCP continue using existing OIDC credentials
or service-account tokens, and may start challenges; they cannot submit a local
password or finish a local decision. There is no new human PAT or local CLI bearer.
A single-person install still applies through a distinct CI/bootstrap service
account (O2); local login must not bypass anti-self-approval. Quorum requires
separate named local people, not aliases or sessions of one account: each local
account names its person, unique per org (R121, §5).

The complete feature includes creating further named local accounts, changing one's
password, disabling/re-enabling a principal, root-assisted reset, and sign-out.
It does not include self-service email recovery, account merging, local groups,
SSO linking, automatic policy migration, passkeys or a general identity server.

## 2. Accounts, credentials and protected delivery

Add `PrincipalKind::LocalUser` (`local_user`), distinct from OIDC `User` and
`ServiceAccount`. Local people carry real immutable `PrincipalId`s and direct
role bindings, with no OIDC issuer/subject, no service-account name, and no groups.
Add `LocalUsername`: lowercase ASCII `[a-z][a-z0-9-]{1,62}`, exact comparison,
unique within the org. Display text is separate and never authorises. A local
account and an OIDC user with the same display are different principals; no
automatic conversion by email or username is allowed.

An additive `local_accounts` table holds `org_id`, `principal_id`, `username`,
`password_phc`, `credential_epoch`, `state` (`delivery_pending`, `setup_required`, `active`,
`reset_required`), `temporary_expires_at`, `temporary_exchanged_at`, and timestamps/ActorRefs for creation
and credential changes. Only a PHC verifier is stored, never a password. Epochs are positive signed 64-bit integers, advanced with a checked increment; exhaustion refuses without writes. A second
`local_setup_tickets` table holds hashed random ticket IDs, account/epoch,
creation/expiry/consumption times. Account+principal+initial global admin binding
and their outbox events commit in one store unit of work; password changes and
ticket consumption likewise commit together. No sessions are persisted.

The existing `principals` user CHECK requires OIDC fields. Using a distinct
`local_user` kind avoids rebuilding that table or inventing an issuer; store
writers and conformance tests enforce that its OIDC/name fields are absent.
All principal parsing, human predicates, binding inputs, last-admin queries,
Cedar entity construction and quorum revalidation must explicitly support the
new human kind. Never map it to a service account or forge an OIDC caller.

Reuse the existing Argon2id implementation and bounded hashing workers, with its
current parameters as a minimum (19,456 KiB, two iterations, parallelism one),
unique 16-byte salts and 32-byte outputs. Add a separate 32-byte
`keys/local-password.pepper` purpose; do not reuse `token.pepper` (SEC-010).
Secret wrappers redact Debug and zeroise buffers. No verifier cache authenticates
passwords; every sign-in/confirmation checks the current credential epoch.

Temporary passwords contain 32 random bytes encoded without ambiguous transport
characters; expire after 24 hours. First successful use atomically invalidates
that password by setting `temporary_exchanged_at` in an epoch-checked compare-and-swap, and exchanges it for a setup-only ticket, expiring in ten minutes
or at the original password expiry, whichever comes first. Concurrent uses yield
one ticket only. The temporary PHC remains solely to reject a permanent password equal to the temporary password; the exchanged marker forbids any later sign-in or exchange. Permanent-password activation replaces that PHC and clears the temporary metadata. Setup tickets have their own HttpOnly/Secure/SameSite=Strict
`__Host-fort_setup` cookie and synchroniser CSRF token, never a normal session.
The setup page accepts a new password and confirmation; successful commit rotates
the credential epoch, consumes the ticket and issues a fresh normal session.
Abandoned/expired setup requires root reissue; restarting fortd discards in-memory
ticket CSRF state and requires reissue rather than reviving a setup session.

Permanent passwords: 15–128 Unicode code points, at most 1,024 UTF-8 bytes; reject
NUL/control characters; do not trim, truncate or silently normalise. Permit spaces
and paste/password managers. Reject the temporary/current password, the username
and a shipped offline common/compromised-password blocklist. No online password
check or periodic forced rotation. The bundled list is a versioned release asset
with licence/provenance, reviewed under normal dependency rules.

Username misses, wrong/expired temporary passwords, disabled users and wrong
passwords return the same public authentication error; use a dummy Argon2 verifier
for unknown usernames. Apply per-source and per-account attempt budgets before
hashing, a global bounded worker pool, bounded username/body length and bounded
rate-limit maps. Recommended defaults: five account attempts/minute, thirty
source attempts/minute, 60-second cooldown, four concurrent hashes and two-second
queue timeout. Do not permanently lock an account through public failed attempts.

`fort up` local mode provisions only when no global administrator binding exists,
including qualifying OIDC group bindings. It never silently installs a second
admin on an existing installation. A root-only explicit `fort admin local create`
command adds a named person with specified direct bindings; root-only
`fort admin local reset <principal-id>` replaces a lost credential. These commands
use the audited admin socket but require peer uid 0 specifically; membership in
the `fort` group alone cannot mint human credentials. Initial provisioning and
reissue share an install/bootstrap lock and transactional uniqueness guards.

Bootstrap selection is exclusive: fresh local-mode install runs the local
administrator transaction **instead of** legacy S21 service-account bootstrap,
not after it. OIDC-mode S21 is unchanged. Both modes use the same no-global-admin
guard; a pre-existing bootstrap service account counts and prevents automatic
local provisioning. An operator converting that install uses explicit audited
root local-create, rather than deleting the guard or auto-creating another admin.

Provider/tool-secret setup has a supported non-SSO CLI path despite the console's
metadata-only secret pages. Root uses existing admin-socket IdentityService
operations to create a named automation service account, bind only required
operator/provider/tool permissions in scope and issue its normal revocable
`arc_pat_` token (default 90-day TTL, existing maximum applies). The root CLI
stores/delivers that token in the existing 0600/0700 credential path, never logs
or arguments; the operator uses existing `fort login --token-stdin` and provider/
tool-secret stdin commands. No temporary 24-hour bootstrap token must remain
valid, no external SSO or new human token grant is required. Document provisioning,
expiry/rotation/revocation and safe file transfer. Service-account actions retain
their own actor attribution and every APR-003/O2 self-approval check; the token
cannot complete approvals. Cloud templates do not silently publish an additional
long-lived token: this is an explicit root-assisted operational setup step.

Write delivery into an invoking-user-owned 0700 directory and 0600 file, refusing
symlinks, wrong ownership or broad permissions; atomic write, fsync and rename.
The transaction initially leaves the account in `delivery_pending`, which cannot
authenticate. Only after durable file delivery does a second epoch-checked
transaction activate temporary use. A crash before activation requires explicit
root reissue; after activation the private file is already durable. Failed file
delivery never activates the password. Print only the path, public console URL
and expiry. Never place credentials in
stdout/stderr/journal, shell arguments, environment variables, Terraform state,
cloud user-data/instance metadata, ledger payloads or metrics. An interrupted
delivery leaves no usable undocumented credential: revoke it and require explicit
root reissue; never display the stored secret later. Re-running install does not
regenerate an active user's credential. Ordinary browser admins can disable a
user and ask host root to reset; they cannot retrieve another human's replacement
credential. A user changes their own password using their current password.

Protected file delivery is the direct-install path. The AWS/GCP Terraform path
uses the same root-only staged file handoff and an explicitly configured installer
adapter to publish `{username, temporary_password, expires_at, console_url}` into
a dedicated AWS Secrets Manager or GCP Secret Manager output secret. Terraform
may provision the empty secret resource, retention settings and IAM policy, but
never a secret version or a generated password. Its outputs contain only resource
references and operator retrieval instructions. The VM metadata/startup script
contains only non-secret configuration and resource references.

For cloud delivery, root staging remains `delivery_pending` until the adapter
confirms publication; uid-0 finalisation then activates that exact unexpired epoch. On an
uncertain network result retry the same epoch and private file, never create
another user/password. AWS uses an epoch-derived stable PutSecretValue client
request token. GCP AddSecretVersion may create duplicate versions on an ambiguous
retry; each contains the same single-use credential, not another authority.
Record only non-secret delivery state/epoch/resource reference in an atomic root
0700/0600 progress record. A lost staging file or expired credential requires
explicit root reissue; do not reset/rebootstrap automatically. A completed marker
allows restart/install retry to skip publication and provisioning. Delete private
staging data only after confirmed publication and activation, then fsync its
directory. No adapter ever reads the output secret back.

The VM workload identity receives only `secretsmanager:PutSecretValue` on the
exact output-secret ARN (AWS), or `secretmanager.versions.add` on the exact secret
(GCP), with no output-secret read, list, delete, IAM, or wildcard resource access.
Existing access to the separately configured TLS/OIDC input secrets remains
scoped independently. Human retrieval permission belongs to an explicitly named
operator identity/group, not the VM. Use provider HTTPS APIs with bounded timeouts
and redacted error handling; never pass payloads in command-line arguments or
shell tracing. Neither Terraform data sources, cloud outputs, logs nor metadata
receive secret values. Existing TLS certificate/private-key input handling,
ingress restrictions and remote-console TLS requirement remain in force.

## 3. Sessions and the API boundary

Local normal sessions reuse CON-002 cookie entropy/flags/hash-only storage and
the existing idle/max limits, caps, security headers and restart invalidation.
Session records gain a discriminant: OIDC token-backed or local principal+epoch.
They store neither the local password nor a transferable local bearer. Each
request rechecks enabled state, credential state and epoch; store failure denies.
Password change, root reset, disable and credential revocation invalidate every
local session, setup ticket and pending local challenge before returning success.
Reset revokes authentication without deleting bindings or bypassing last-admin
protection. Disable/re-enable retains an Active account's permanent PHC for a new fresh login, while advancing the epoch on both transitions. Temporary/setup credentials are cleared to `reset_required` and need root reissue. Re-enable never revives old sessions/tickets/challenges. Lost-password
recovery uses root; `fort up` is not a recovery bypass.

Extend the console/API composition with an unforgeable, process-local verified
caller capability defined and created by `fort-authn` after session+epoch verification.
Its constructor is private; it carries the local principal, session identity and
credential epoch. The console can request validation, not construct a Caller
from browser fields. A dedicated console-router entry accepts this capability
and feeds the same `AuthzLayer`/permission checks as bearer callers. The TCP API
and admin socket entry strip/refuse all caller extensions and never read cookies
or local-password headers. The console already constructs a fresh request;
retain that discipline and strip incoming authorization/cookie/internal headers.
No public header or deserialisable wire value creates the capability.

Add `AuthVia::LocalSession` for audit attribution and additive local-user wire
kind/username fields to principal views and binding selectors. Existing
`SubjectInput::User(id)` means a human ID, accepting both human kinds after the
amendment; issuer-qualified OIDC subject selectors remain OIDC-only. Disabled
principals, anti-escalation and last-admin protection apply identically.

## 4. Fresh browser confirmation for an approval

`ask.step_up: any` may accept the new local-password method. `ask.step_up: oidc`
continues requiring OIDC; local sign-in never satisfies it, even with a fresh
password. Do not change the selector grammar or silently rewrite existing rules.
The no-SSO UI explains an OIDC-only refusal and directs an authorised operator to
review the policy. An apply tightening any→oidc refuses pending local challenges
and invalidates grants under the existing rebase rules (APR-020).

`BeginDecision` keeps its existing precheck and frozen binding, adding an explicit
local-browser challenge result for a local principal. It creates a persisted
`StepUpMethod::LocalPassword` challenge and returns only a same-origin confirmation
URL and expiry, never proof material. CLI/MCP may show that URL; a browser must
sign in as the challenger. A challenge is bound to principal, approval ID, exact
grant hash, decision, scope, nonce and credential epoch; the nonce is server-held.
It expires at min(120 seconds, approval expiry), observes the three-open-challenge
cap, and is single use. Restart abandons local challenges before serving requests.

`GET /auth/local/confirm/<challenge-id>` first requires an active local session
of the challenger principal, its current credential epoch and current
`approvals:read` in that approval's project. Resolve only minimal challenge and
project metadata for these checks; do not load canonical call bytes or render
details until all pass. A challenge URL is an identifier, never a credential.
Unauthenticated, other-principal, revoked-session and removed-read-permission
requests return no call details (including no tool, arguments, hash or decision).
After authorisation it shows server-rendered stored call data, hash prefix,
decision and scope. It changes no decision. The normal SPA does not
collect the confirmation password; a dedicated Fort page does. Its
`POST /auth/local/confirm/<challenge-id>` requires an active local session of the
same principal, exact Origin, session CSRF and a fresh password in a bounded
no-store request body. Cookies, a prior login or a previous confirmation alone
never suffice. A submitted password is verified after challenge creation and
only for that challenge; no reusable reauthentication grace period exists.

The server builds `StepUpProof` with `StepUpEvidence::LocalPassword` and
`StepUpVia::LocalPassword`, containing challenge ID, credential epoch and verified
time (never password/hash). It invokes the existing book decision pipeline,
rechecking RBAC, anti-self-approval, method requirement, stop/generation/apply,
expiry, distinct humans and earlier quorum votes. The store transaction checks
the credential epoch/state, challenge binding and single-use consumption alongside
decision/grant/outbox writes. Concurrent reset/disable either precedes the
decision and refuses it, or follows the committed decision; no stale proof
commits after credential revocation has returned. Credential resets also void
earlier local quorum votes by epoch before they can count at final quorum.

No general-purpose CompleteDecision RPC exists. Neither gRPC, CLI/MCP, service
accounts, break-glass nor an OIDC session can submit local proof. Failed password
attempts use the same budgets as login, record no secret and never produce a
grant; five wrong attempts abandon that challenge. Cancel, expiry, policy change
or a used nonce cannot be retried as another decision or scope.

**Apply pre-approval (M08h5, AUTH-019).** A service account or break-glass caller that
may apply a bundle but cannot sign in names a local person (`fort apply --pre-approve
--approver <login>`). The server stores a `purpose = preapprove` row for that person with
`method = local_password` and their credential epoch, and returns
`<console.public_url>/auth/local/apply/<challenge-id>`; no device flow starts and no
RPC, bearer or cookie completes it. `GET /auth/local/apply/<challenge-id>` with no
active local session shows only a request to sign in (with a return path on this
origin: a link from a terminal, Slack or mail is a cross-site navigation, which does not
carry the `SameSite=Strict` session cookie). With one, it shows nothing until the
session, the row (intact, a local pre-approval for exactly this person at exactly this
epoch) and every permission of the stored diff's requirements pass, then renders only the
stored snapshot: bundle, replaced bundle, policy hashes, each widening and requirement,
every field escaped. `POST /auth/local/apply/<challenge-id>` has the checks of the approvals'
confirmation (session, exact Origin, CSRF, fresh password for that challenge, the same
five-attempt rule) and records the pre-approval. Its page and trait are
separate from an approval's, so neither proof can satisfy the other. A password reset, a
disable, a revoke or a removed permission before the apply voids an unused pre-approval:
the store re-reads the account in the transaction that completes or spends it, and the
apply re-checks the approver. The apply confirmation has its own attempt table (three slots
per person, freed as challenges end: each confirmation first frees the slots of that person's
challenges that its own store says are over); a person with more open apply challenges gets
"busy", and nothing is decided.

## 5. What the human protection does and does not promise

This is password reauthentication, not MFA or phishing resistance. Under the
existing threat model, T1 agents cannot reach operator listeners or hold human
credentials, and T5 assistants with CLI/MCP/bearer authority cannot submit the
password through their operator interfaces. A browser session stolen alone does
not decide. This is coherent with the existing accepted device-code/Slack human
confirmation model; adding a second factor is not needed to fulfil that baseline.
An assistant controlling a user's password manager or browser and knowing their
password can act as that user, as an attacker controlling the existing IdP/Slack
session can. Origin/CSRF prevents cross-site requests, not authorised browser
automation or phishing. State this limit in the threat model, never claim the
dedicated page proves a biological human. OIDC-required rules retain their
stronger configured issuer freshness; local proof is never substituted.

Root remains trusted (design/12). Allowing an ordinary admin to choose or receive
another user's replacement credential would add impersonation power and weaken
the current human-identity separation. The recommended root-delivery limitation
avoids that new power. An administrator can still create bindings; accounts
represent people only after trusted provisioning. Each local account names the person it is for, an email address root gives, and
one person holds one local account (R121, owner decision 2A on #441): a second
account for that person is refused, and an account with no person recorded (the
first administrator from `fort up`, older accounts) confirms no approval and no
apply until root runs `fort admin local attest`. This rests on root's word: it
makes two accounts for one person a refused or knowingly false recorded
statement, not proof that the accounts belong to different biological people. Existing grants already committed are not silently revoked by
a password change; pending local proof and votes are invalidated, while ordinary
grant expiry/stop/policy/generation rules remain authoritative.

## 6. Adopted interfaces and implementation boundaries

Exact M25a Rust signatures and the 5,200-line ceiling were accepted by the
[coordinator on PR #333](https://github.com/spawningpool/fort/pull/333#issuecomment-6849132824)
and reviewed at gate 2. The table spans the whole track; it does not move M25b–e
behaviour into M25a or permit additional routes or public methods. Core-neutral
`LocalSessionAuthority` and `LocalPasswordStepUp` are declarations only in M25a.
`fort-authn::VerifiedLocalCaller` has private fields, no public constructor and no
provider implementation in M25a. Enabled-but-unwired `auth.local` is rejected.

| Surface | Bounded addition |
|---|---|
| fort-core identity | LocalUser, LocalUsername, LocalSession auth attribution and local-auth/challenge provider traits |
| fort-core approval/stepup | LocalPassword method/via/evidence; local credential epoch on proof and decision evidence; existing binding digest unchanged |
| fort-store | LocalAccountRepo with atomic provision, temporary exchange, activate/change/reset/revoke, epoch read and challenge-aware decision guard; fake and conformance suite |
| fort-authn | local verifier, setup and challenge orchestration, opaque trusted caller capability with private constructor; OidcStepUp unchanged |
| fort-console | optional local provider in ConsoleDeps; discriminated sessions; local auth routes; dedicated confirmation handler; no fort-store dependency |
| fort-api / fortd | separate verified-console entry to shared authz; BeginDecision local result; root-only audited provisioning/reset handlers and wiring |
| proto/fort/v1 | additive local principal kind/username and local challenge URL/result; admin local create/reset requests denied except uid 0 UDS |
| fort-config / CLI | opt-in auth.local; root local create/reset and staged-delivery finalisation; up delivery; no human local bearer login |
| customer Terraform | local/OIDC mode selector, dedicated output-secret reference, exact scoped publish IAM and human retrieval binding; shared root installer adapter; no secret values in Terraform |
| ledger | existing identity_changed plus local credential changes; challenge/decision records identify local method and epoch; no credentials or PHC values |

Local HTTP additions on `console.listen` (all disabled without auth.local):
`GET /auth/login` is the entry when local sign-in is on (M25d): local only answers 303 to
`/auth/local/login`, local with OIDC shows a page offering both, and `method=oidc` starts the
existing OIDC login unchanged; the `return` path passes the same-origin check, is re-encoded as
one query value and survives the local sign-in (a foreign or control-character value is dropped).
`GET /auth/local/password` is the change-password form for a normal local session (none: only a
link to sign in). `GET /auth/local/login` creates a ten-minute pre-auth cookie/CSRF context;
`POST /auth/local/login` consumes that context and verifies username/password;
`GET /auth/local/setup` and `POST /auth/local/setup` use only setup authority;
`POST /auth/local/password` requires a normal session, its CSRF and current password;
`GET /auth/local/confirm/<challenge-id>` and `GET /auth/local/apply/<challenge-id>` and their POSTs follow §4.
`GET /auth/local/login?return=<path>` keeps a same-origin return path on the server with the
pre-auth context and sends the person there after sign-in.
Every POST requires exact Origin and synchroniser CSRF before body collection,
bounded content length and no-store responses. Reuse existing logout/session
routes. Return paths must satisfy the existing same-origin path checks.

**Provisioning and recovery (M25d).** One root-only service, `fort.v1.LocalAdminService`, on
the admin socket: `StageLocalAccount` (`BOOTSTRAP`, `CREATE`, `REISSUE`), `FinalizeLocalDelivery`
and the read-only `GetLocalDeliveryState`. Each call is refused unless the caller is uid 0 on
the admin socket (a `fort` group member, a bearer holding `identities:manage` and a local user
are all refused, and the refusal is recorded with the real actor); the console's forwarder
refuses the service's paths. The temporary password is returned once, by `StageLocalAccount`,
and is delivered by the CLI in this order: prepare the invoking user's directories, stage,
write `~/.config/fort/local-accounts/<username>.json` (0600) as that user, finalise. A failure
after staging leaves the account in `delivery_pending`, which cannot sign in, and the command
names `sudo fort admin local reset <principal-id>`. `fort up --local-auth` replaces the
bootstrap-token step S21 (no fallback; the server's `provision_bootstrap` decides whether an
administrator already exists); `fort admin local create|reset` and `fort admin ops-account
create` take the lifecycle lock, with `up.pending` allowed so recovery is never blocked.
`PutRoleRequest.create_only` makes `ops-account`'s preset role atomic: the existence check is
inside the identity write lock, so an existing role is never overwritten. The operator guide is
[`docs/guide/local-accounts.md`](../guide/local-accounts.md).

**Cloud handoff (M25e).** The cloud path uses three additions to the CLI and nothing new on the
server:
- **The deferred base install.** `fort up --local-auth --no-console` on an install with no local
  mode recorded installs the base and defers the first administrator. It renders
  `auth.local.enabled = false`, records no local mode, creates no account, password or token, and
  D17's "no enabled global admin" row warns for that run only.
- **Handoff delivery.** `fort up --local-auth --local-delivery handoff --local-handoff-dir <dir>`
  (root, with the console) stages the administrator. It writes
  `{username, temporary_password, expires_at, console_url, principal_id, epoch}` atomically to
  `<dir>/<username>.json` (`0600`, in a root-owned `0700` directory with no symlink in its path)
  and does **not** finalise. A rerun that finds `NEEDS_REISSUE` and a valid file for that same
  principal resumes: it finishes the install without restaging or rewriting anything.
- **Finalisation.** `fort admin local finalize <principal-id> --epoch <n>` (root, lifecycle lock)
  prints `activated` or `already active`. On a stale epoch (`FAILED_PRECONDITION`
  `delivery_not_pending`) it reads `GetLocalDeliveryState`. Only `SETUP_REQUIRED` or `ACTIVE`
  above the recorded epoch is `superseded`: nothing is activated, and the run exits 0. Every
  other answer exits 1 and names `fort admin local reset`.

The customer Terraform modules' `auth_mode = "local"` runs this sequence from the VM's onboarding
helpers (`deploy/terraform/customer/README.md`).

Required doc updates: SPEC §§3.5/3.9/3.11/4/5; architecture §§B–G; designs
03, 04, 05, 06, 11, 12, 15 and 17; glossary's human definition; RESOLUTIONS
records the actual decision. Existing AUTH-011 remains OIDC-only: local Slack
linking is out of scope. OPS-013/AUTH-009 remain service-account-bootstrap rules;
new local bootstrap has a separate contract and never repurposes their token.

## 7. Exact adopted rules

The [owner adopted these exact amendments](https://github.com/spawningpool/fort/pull/332#issuecomment-6848682451);
M25a applies them to CONTRACTS.md. Unmentioned sentences, especially probe-only
exceptions, remain unchanged. Future-card tests remain allocated in build-plan
§6b; adoption does not imply their runtime paths are implemented.

- **APR-001:** add after the Slack alternative: “or a local-password confirmation
  on fortd's dedicated browser route, requiring an active local-human session and
  a newly verified password for that challenge (AUTH-014…018).” Replace “no
  client-callable RPC completes one” with “no client-callable RPC completes one;
  the dedicated local browser POST is the sole local confirmation endpoint and
  cannot accept a bearer or a session alone.”
- **AUTH-010:** qualify its existing issuer/subject/freshness/device-code clauses
  as “For OIDC proofs”; append: “A local proof additionally requires the same
  local principal's active session, fresh password verification after challenge
  creation, matching credential epoch, exact Origin and CSRF, and an unexpired,
  unconsumed server-held challenge; no local proof satisfies an OIDC requirement.”
- **APR-019:** qualify the current expiry calculation as OIDC and append: “Local
  challenges expire at the earlier of 120 seconds and approval expiry; the same
  single-use and per-principal cap apply; restart abandons local challenges.”
- **CON-001:** replace its first sentence with “The ordinary console SPA can only
  begin, inspect or cancel an approval decision. Completion uses the existing
  OIDC/Slack paths or the dedicated local confirmation route defined in design/18
  §4; no gRPC-web decision-completion operation exists.” Preserve its route-table
  restriction, extending that table only with design/18's routes.
- **CON-007:** prefix “OIDC sign-in”; append “Local sign-in follows AUTH-014…018
  instead; it never fabricates an OIDC exchange or token.”
- **CON-008:** append “Local sessions also end on a credential epoch change,
  reset or revocation; every subsequent request checks current state.”
- **AUTH-012:** include local password, setup session and local confirmation in
  the enumerated paths.
- **AUTH-014:** “Local accounts are distinct human principals with direct role
  bindings and no OIDC groups or service-account tokens. They authenticate only
  when auth.local is enabled. Local proofs never satisfy an OIDC-only rule.”
- **AUTH-015:** “Initial and replacement local passwords have at least 256 random
  bits, expire within 24 hours and can be exchanged once for setup-only authority.
  No normal API access or approval is possible until a permanent password is
  committed. Only salted Argon2id verifiers with a purpose-specific pepper are
  stored; delivery is only through a private operator-owned file or an explicitly
  configured installer adapter publishing from a protected root handoff to a
  dedicated cloud secret store using exact scoped VM-identity permissions, never
  logs, arguments, metadata, Terraform state or value-bearing Terraform outputs.”
- **AUTH-016:** “Local credential changes, reset and revocation atomically advance
  a credential epoch and ledger outbox record. Before success returns, all prior
  sessions, setup tickets and pending proofs are refused; revoked-epoch quorum
  votes cannot count. Disable/re-enable never revives them.”
- **AUTH-017:** “A local decision needs a new password verification bound to one
  active human principal and the server-held approval/hash/decision/scope/epoch
  challenge. Exact Origin and CSRF are mandatory; proof and challenge are consumed
  with the existing decision/grant/outbox transaction. A cookie, bearer, temporary
  password or setup ticket alone never decides. Loading or displaying a local
  confirmation's call details also requires the active same-principal session,
  current credential epoch and current project approvals:read permission.”
- **AUTH-018:** “Local authentication uses indistinguishable failure responses,
  bounded account/source attempt budgets and hashing concurrency, and bounded
  inputs/state. Permanent passwords follow design/18's length and offline-blocklist
  policy. Passwords, verifiers and setup material never enter logs or the ledger.”
- **OPS-019:** “Local bootstrap is explicit, creates no admin if a global admin
  already exists, and is idempotent under concurrent/repeated installation.
  Creating or replacing another local human's credential requires audited uid-0
  administration; ordinary admins cannot obtain it. Reissue revokes earlier
  temporary authority and delivers the replacement only as AUTH-015 specifies.
  Cloud publication retries reuse the same pending credential epoch and never
  create a second administrator or automatically reset an existing account.”

The coordinator's technical interface decision is recorded in §6. Host-root-assisted
recovery is the adopted first delivery; remote admin-controlled credential
replacement is out of scope because it adds human impersonation power. Once the
feature is complete, daily login and approvals require no VM access.

## 8. Verification and references

The registered implementation cards and named tests are in
[`../build-plan.md §6b`](../build-plan.md#6b-separate-owner-requested-track--m25-optional-local-accounts).
PR #332 registered the cards and merged the planning record; it did not implement the feature. Use TestClock,
real SQLite and fake conformance, concurrent temporary exchange/reset/decision
tests, served-router transport isolation tests, and final browser e2e. Each card
also runs repository-required checks; no integration is called complete while
only an internal helper is tested.

Primary guidance, checked by the coordinator: [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)
for single-factor password length and offline blocklist policy;
[OWASP authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
for rate limits and reauthentication; [OWASP sessions](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
for rotation and invalidation. These inform this design, not a certification claim.
