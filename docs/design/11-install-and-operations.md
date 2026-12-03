# 11 — `fort up` and day-2 operations

Status: draft for build, 2026-10-22. Owner prefix: **OPS**. Crates: `bins/fort` (the `up`, `doctor`, `upgrade`, `backup`, `uninstall` commands), `fort-openshell` (rendering `gateway.toml` and the gateway env file), `fort-store` (migrations, backups). Reads with [`../architecture.md`](../architecture.md) §A, §F7, §G, §H, [`../engineering-standards.md`](../engineering-standards.md) §3, [`../CONTRACTS.md`](../CONTRACTS.md). Related: doc 06 (daemon composition, config schema), doc 07 (interceptor bindings), doc 08 (provider profiles), doc 10 (tool network, relay), doc 12 (threats).

Markers: **[live]** = confirm in the M0 spike; **[decision]** = decided: implement the stated recommendation (owner and lead sign-off, see the top of [`RESOLUTIONS.md`](RESOLUTIONS.md)).

---

## 1. Purpose and scope

One command, `fort up`, turns a fresh Ubuntu 24.04 VM (x86_64 or arm64) with Docker into a running Fort installation: pinned OpenShell gateway, keys and certificates, both services under systemd, firewall rules, a bootstrap admin token, and a passing `fort doctor`. Day-2: verification, upgrades and rollbacks of pinned Fort/OpenShell pairs, backup/restore, uninstall, logs/metrics and runbooks.

**In v0:** Ubuntu 24.04 LTS, systemd, Docker Engine ≥ 28.0, OpenShell v0.1.9 Docker driver, single VM. A macOS developer path (Docker Desktop) is **not supported in v0** (owner decision 2026-10-28, M0 sign-off, M0 L-A11 not run); §3.12 keeps the sketch for later.

**Not in v0:** Kubernetes/Helm and `fort attach` (v0.x; `attach` reuses the renderer in this doc to print a config snippet), other distros, rootless Docker, Podman, the OpenShell VM driver, KMS-backed keys, automatic certificate rotation of the OpenShell PKI (manual command only), encrypted backup archives (v0.x seam: `--encrypt-to`).

---

### 1.1 Adopted optional local installation (M25d/e, R119)

Design/18 §§1–2 defines a separate opt-in local mode; M25a adds no installer
commands or usable credentials. The M25d local bootstrap replaces legacy S21
service-account bootstrap, never follows it. Both keep the no-global-admin guard,
including qualifying group admins; repeated/concurrent install cannot add another
administrator. Root-only audited creation/reset requires peer uid 0, not merely
membership in `fort`. Existing AUTH-009/OPS-013 remain token-bootstrap rules.

Direct installation durably writes the random expiring temporary password to an
operator-owned 0700/0600 path before activating its exact epoch. First use grants
setup authority only. Lost or interrupted handoff needs explicit root reissue;
rerunning install does not reset active accounts. A new `local-password.pepper`
purpose belongs to M25b and never reuses token pepper. Normal browser admins may
disable users but cannot receive their replacement credentials. A separate scoped
service account supports provider/tool-secret CLI setup without external SSO;
no local human bearer or extra automatically published long-lived token exists.

M25e's AWS/GCP adapter publishes from protected root staging to a dedicated secret,
then uid-0 finalisation activates that same pending epoch. Ambiguous retries reuse
the same credential/epoch; a completed progress marker skips provisioning and
publication. AWS uses a stable epoch-derived request token; duplicate GCP secret
versions carry the same single-use credential. VM IAM grants exact-secret publish
only, with human retrieval separately scoped. Terraform/user-data/outputs contain
references only. No adapter reads the secret back or emits credential values.
Existing ingress, remote-console TLS and OIDC-mode install behaviour remain.

## 2. Interfaces

### 2.1 CLI (subcommands owned by this doc)

All need root except `doctor` (runs unprivileged with reduced checks, full checks as root).

```text
fort up [flags]                         install or converge; idempotent (OPS-001)
  --api-addr <ipv4>                     bind for :7443; default: primary IPv4 of the default-route interface (R24; fortd's own default is 127.0.0.1)
  --api-name <dns>...                   extra DNS SANs for the API certificate
  --openshell-tarball <path>            offline install: local openshell-gateway tarball (hash still verified)
  --images-dir <path>                   offline install: docker-save archives of the pinned images
  --oidc-issuer <url> --oidc-client-id <id> [--oidc-audience <aud>] [--oidc-groups-claim <claim>]
  --console | --no-console              enable/re-enable the console / persist off and forget its settings
  --console-listen <addr:port> --console-public-url <url> --console-tls-cert <f> --console-tls-key <f>
  --console-environment-name <text> --console-oidc-client-id <id> --console-oidc-client-secret-file <f>
                                        a flag replaces one field; an off installation needs --console to re-enable
  --slack-app-token-file <f> --slack-bot-token-file <f>   copied to /etc/fort/secrets (fort:fort 0600)
  --slack-app-id <id> --slack-team-id <id> --slack-default-channel <id>   all five together the first time;
                                        a later run may give the files alone or the ids alone
  --step-up-client-secret-file <f>      copied to /etc/fort/secrets/step_up.client_secret (fort:fort 0600);
                                        renders step_up.oidc.client_secret_path (Google's device client needs one)
  --no-step-up-client-secret            remove it (warns while an OIDC issuer is configured)
  --step-up-client-id <id>              step_up.oidc.client_id (needs an OIDC issuer)
  --ledger-retention-days <n>           ledger.retention.max_age_days: 0 keeps everything, else 30..=36500
  --firewall nftables|none              default nftables
  --override-check <check-id>...        proceed despite a failing prerequisite (recorded; OPS-005)
  --rotate <key>...                     ca-leaves | openshell-pki | attest | otlp | toolsecrets-kek | ledger | pepper | slack-action
  --dry-run                             print the plan (every step: skip | create | update(+diff) | fix-perms) and exit
  --reissue-bootstrap-token             revoke the bootstrap-admin's tokens and issue a new one (§3.11)
  --yes                                 non-interactive

fort doctor [--json] [--deep] [--probe [--keep-on-failure]]       verification (§3.6); --deep starts a canary sandbox;
                                        --probe runs the escape test (design/16; needs system:admin)
fort upgrade --to <version> [--release-dir <path>] [--yes]
fort upgrade --rollback                 back to the pair recorded before the last upgrade
fort backup create [--out <file>]       default /var/backups/fort/fort-<host>-<UTCts>.tar.zst
fort backup verify <file>
fort backup restore <file> [--yes]
fort admin bootstrap                    (called by `up`; no-op if a global admin exists)
fort admin recover                      break-glass admin token via the admin socket (root/group fort)
fort logs [--gateway|--all] [--since 1h] [--follow]       wraps journalctl
fort down                               stop and disable both services; keeps everything
fort uninstall [--purge --confirm-purge=<hostname>]
```

Exit codes: `0` ok; `1` a step or check failed; `2` usage; `3` prerequisite failed (no override); `78` configuration invalid (shared with `fortd`).

### 2.2 Release manifest (embedded in every `fort` and `fortd` binary)

The pair is pinned at build time; `fort up` installs only what the manifest names (OPS-006). `[fort.images] probe`, `[profiles]` and `[signing]` are optional in the format (M10a filled `[profiles]`, M20a and its release prep the other two): a missing one fails closed where it is read (`doctor --probe` and `fort upgrade` refuse; a profile without a hash is "not pinned"), and `cargo xtask release` refuses to build without them. The file and its parser live in `fort-config` (the TOML text is `fort_config::manifest::EMBEDDED`, a constant in `crates/fort-config/src/manifest.rs`, because ARC-008 lets `include_str!` read only listed data files; the `install.json` type is `fort_config::install_record`), so `fortd`, the API's probe precondition and the reconciler's config-drift watcher read them without depending on `fort-cli` (architecture §B, R78).

```toml
# release-manifest.toml — fort_config::manifest::EMBEDDED, compiled in; also published as a release asset, signed
fort_version = "0.1.0"
schema_state  = 7          # highest state.db migration this build ships
schema_ledger = 3          # highest ledger.db migration this build ships

[openshell]
version = "0.1.9"
commit  = "ce58cf8"
[openshell.gateway.x86_64]
url    = "https://github.com/ai-openshell/openshell/releases/download/v0.1.9/openshell-gateway-x86_64-unknown-linux-gnu.tar.gz"
sha256 = "c32085d64ccef037121c0e87bee1a57d6e886d77f77bb8b260cb08f0a6cce6a3"   # upstream checksums file; re-checked on the VM (M26a, L-A1)
[openshell.gateway.aarch64]
url    = "https://github.com/ai-openshell/openshell/releases/download/v0.1.9/openshell-gateway-aarch64-unknown-linux-gnu.tar.gz"
sha256 = "a41701c2dc7ac1aba13b0d48678dcb95090055aa42a2103b2ae712fb79338b1a"   # upstream checksums file; re-checked on the VM (M26a, L-A1)
[openshell.images]
# multi-arch OCI index digests of tag 0.1.9 (still published under ghcr.io/nvidia/openshell;
# v0.1.10 moves to quay.io/ai-openshell); re-checked on the VMs (M26a, L-A1). v0.1.5's are in M0 L-A1.
supervisor      = "ghcr.io/nvidia/openshell/supervisor@sha256:f1ec231b5dbe5b6a40c33acb2ac847995aabb959a56134ef6d7d7aa4f43199d3"
sandbox_runtime = "ghcr.io/nvidia/openshell/sandbox@sha256:e57d07cd6cc1fc314b80368d6b51ec6fbf825fb62cd8f081312941180846866f"
default_image   = "nvcr.io/nvidia/base/ubuntu@sha256:7e0f726d635d440d28a7f18e6498d3bdb76c7038bd4c90a090c21eb7c9f40686"   # never used by Fort-created sandboxes; pinned anyway
[fort.images]
probe           = "ghcr.io/getfort/fort-probe@sha256:<…>"           # `doctor --probe` agent + tool server image (design/16 §2.4)

[profiles]                                                             # doc 08 owns the templates; keys = design/08 ProviderKind names
anthropic = "sha256:<…>"
openai = "sha256:<…>"
openai-compatible = "sha256:<…>"
bedrock = "sha256:<…>"
vertex = "sha256:<…>"
azure-openai = "sha256:<…>"

[signing]
minisign_pubkey = "RWS…"    # verifies the next release's manifest and binaries during `fort upgrade`
```

### 2.3 Install record

`/var/lib/fort/install.json` (0640 root:fort), written by `up`/`upgrade`/`restore`, read by `doctor` and `fortd`:

```json
{
  "fort_version": "0.1.0", "openshell_version": "0.1.9",
  "previous": {"fort_version": null, "openshell_version": null},
  "docker0_ip": "172.17.0.1", "api_addr": "10.0.1.12", "tools_subnet": "172.30.0.0/24",
  "firewall": "nftables",
  "rendered": {
    "/etc/openshell/gateway.toml": "sha256:…",
    "/etc/fort/openshell-gateway.env": "sha256:…",
    "/etc/fort/fortd.toml": "sha256:…",
    "/etc/systemd/system/fortd.service": "sha256:…",
    "/etc/systemd/system/openshell-gateway.service": "sha256:…",
    "/etc/systemd/system/fort-firewall.service": "sha256:…",
    "/etc/fort/firewall.nft": "sha256:…",
    "/etc/systemd/system/systemd-time-wait-sync.service.d/fort.conf": "sha256:…"
  },
  "held_packages": ["docker-ce", "containerd.io"],
  "time_wait_unit": "chrony-wait.service",
  "overrides": [],
  "updated_at": "2026-10-22T10:00:00Z"
}
```

`inputs` (optional; owner decision D10 on PR #123) records the install flags a later `fort up` reuses when they are not given again: `{"api_names": ["fort.internal"], "oidc": {"issuer": "…", "client_id": "…", "audience": null, "groups_claim": null}}` (`oidc` is `null` without OIDC). `slack` holds `{app_id, team_id, default_channel}` when Slack was set up (absent otherwise). `console` holds the console's `listen`, `public_url`, `environment_name`, OIDC client id and the three file *paths* (TLS certificate, TLS key, client secret file), never a file's contents. `step_up` holds `{client_id, secret_installed}` and `ledger_retention_days` the retention, when given (both absent otherwise; SPA-435). It holds no secret; a flag given again replaces the recorded value.

---

## 3. Behaviour

### 3.1 Prerequisite checks (`up` step S01; also `doctor`)

Every check has an id, runs before any change, and blocks `up` unless overridden by id (OPS-005). Overrides are written to `install.json` and, once `fortd` runs, to the `system` ledger stream (`install_override {check, by: "break-glass:0"}`).

| Id | Check | Pass condition | How |
|---|---|---|---|
| `os` | distribution | `/etc/os-release` `ID=ubuntu`, `VERSION_ID="24.04"` | file |
| `arch` | CPU | `uname -m` ∈ {`x86_64`, `aarch64`} | uname |
| `systemd` | init | PID 1 is systemd ≥ 255, `/run/systemd/system` exists | `systemctl --version` |
| `kernel` | version | ≥ 6.2 (Ubuntu 24.04 GA is 6.8) | uname |
| `landlock` | LSM enabled, ABI ≥ 3 | `landlock` in `/sys/kernel/security/lsm` **and** kernel ≥ 6.2, which implies ABI ≥ 3 (ABI 3 landed in Linux 6.2; owner decision D7 on PR #123: no `landlock` crate, no syscall probe) | OpenShell requires ABI 3 (`docs/about/support-matrix.mdx:178`) |
| `cgroup2` | unified hierarchy | `/sys/fs/cgroup/cgroup.controllers` exists | file |
| `docker` | Engine reachable, version | Docker API `/version` `Version` ≥ 28.0 (`support-matrix.mdx:138`), `CgroupVersion=2`, `Driver` is `overlay2` or `overlayfs` | bollard |
| `docker0` | default bridge | network `bridge` exists with an IPv4 gateway (e.g. `172.17.0.1`), interface `docker0` up | bollard `inspect_network("bridge")` |
| `glibc` | gateway binary | glibc ≥ 2.28 (`support-matrix.mdx:73`); 24.04 ships 2.39 | `ldd --version` / gnu_get_libc_version via `getconf` |
| `disk` | free space | ≥ 10 GiB free on the filesystem holding `/var/lib` and on Docker's `DockerRootDir` | statvfs |
| `ports` | free | 7443 (on api-addr), 7444, 7417, 7449 (127.0.0.1), 7450 (docker0), 17670–17672 (127.0.0.1) free or owned by our units | `/proc/net/tcp*` |
| `subnet` | tools subnet free | `172.30.0.0/24` overlaps no existing Docker network or host route (else pick next free /24 in 172.30–172.31 and record it) | bollard + `/proc/net/route` |
| `time` | clock sync | `timedatectl show -p NTPSynchronized` = yes (step-up `auth_time` ≤ 120 s depends on it) | warn-only |
| `apparmor` | userns restriction | report `kernel.apparmor_restrict_unprivileged_userns`; the canary sandbox in `doctor --deep` is the real test (M0 L-A5: qualifies under Docker's `docker-default` profile; arm64, x86_64 confirmed in phase 2) | warn-only |

### 3.2 `fort up` — exact steps

Each step is *check → plan → apply* and is idempotent (OPS-001). Any file `up` replaces is first copied to `/var/backups/fort/<run-UTC-ts>/<absolute-path>` (root 0700) and written atomically (temp file in the same directory, `fsync`, `rename`, `fsync` dir). Unchanged files are not touched. **Keys are never overwritten** (existing → verify mode/owner/length and fix permissions only); only `--rotate` replaces a key.

| Step | Action |
|---|---|
| **S01** | Prerequisite checks (§3.1). |
| **S02** | Resolve parameters: docker0 IP, api-addr, tools subnet, host name; load existing `install.json`; build the plan. The host name is `/etc/hostname`; when that file is missing or empty (Google Compute Engine's stock Ubuntu 24.04 image has none) it is the kernel's (`/proc/sys/kernel/hostname`). S02 prints which (`S02 hostname <name> (<source>)`) and refuses before any change when neither gives a usable name. `--dry-run` prints it and exits 0. |
| **S03** | Users and groups (§3.3): `groupadd --system fort-icp`; `useradd --system --home-dir /var/lib/fort --shell /usr/sbin/nologin --user-group fort`; `useradd --system --home-dir /var/lib/openshell --shell /usr/sbin/nologin --user-group openshell`; `usermod -aG docker,fort-icp fort`; `usermod -aG docker,fort-icp openshell`. Existing users: only add missing groups. |
| **S04** | Directories and permissions (§3.3 table); create missing, fix wrong owner/mode. |
| **S05** | Install Fort binaries: copy the running `fort` and its sibling `fortd` into `/opt/fort/releases/<ver>/bin/` (0755 root), check each copy's sha256 against its source (the manifest has no entry for Fort's own binaries; M15b2 D5), point `/opt/fort/current` → `releases/<ver>` (atomic symlink swap), and symlinks `/usr/local/bin/fort`, `/usr/local/bin/fortd` → `/opt/fort/current/bin/…`. |
| **S06** | Install OpenShell (§3.4): download (or `--openshell-tarball`) the gateway tarball for the arch, verify sha256 against the manifest, extract `openshell-gateway` to `/opt/openshell/releases/0.1.9/bin/` (0755 root), symlink `/opt/openshell/current`. |
| **S07** | Pre-pull pinned images by digest (supervisor, sandbox runtime, default image) via the Docker API (or `docker load` from `--images-dir`, then verify `RepoDigests`). |
| **S08** | Create/verify Docker network `fort-tools` (doc 10 §3.1). |
| **S09** | Generate keys if absent (§3.5): `ledger.ed25519` (+ `ledger.pub`), `attest.key`, `otlp.token`, `token.pepper`, `toolsecrets.kek`, `slack-action.key`. (`a2a.key` is reserved for the post-v0 A2A release and not created.) |
| **S10** | Fort CA and leaves if absent or expiring within 30 days: `ca.key`/`ca.pem`, `tls/api.{pem,key}`, `tls/mcp-gate.{pem,key}`. |
| **S11** | OpenShell PKI if absent: ephemeral CA (key in memory only), gateway server cert, operator client cert (OU=operator). CA private key is dropped (OPS-008). |
| **S12** | Gateway JWT signing bundle if absent: Ed25519 key pair + `kid`. |
| **S13** | Render `/etc/fort/fortd.toml` (§3.8.3). |
| **S14** | Render `/etc/openshell/gateway.toml` (§3.8.1). |
| **S15** | Render `/etc/fort/openshell-gateway.env` (§3.8.2). |
| **S16** | Firewall (unless `--firewall none`): write `/etc/fort/firewall.nft` and `fort-firewall.service`, `nft -c -f` (syntax check), then start it (§3.9). With `--firewall none` the unit is still installed, over a delete-only table (M15b2 D9). An active unit whose rules changed gets `nft -f` (one atomic replace), never `restart`. |
| **S17** | systemd units (§3.7): write the three units; `systemctl daemon-reload`; `enable fort-firewall fortd openshell-gateway`. Enable the time-sync wait unit of the NTP client in use (`chrony-wait.service` for chrony, `systemd-time-wait-sync.service` for systemd-timesyncd; §3.7.2). Hold the Docker packages that are installed: `apt-mark hold` on those of `docker-ce`, `containerd.io` (Docker's repository) or `docker.io`, `containerd` (Ubuntu's) present, skipping absent ones (§3.15, M0 finding 13). If neither chrony nor systemd-timesyncd is found, no wait unit is enabled and `up` warns. On first install the wait unit is also started (or `NTPSynchronized` checked) before S19 starts the gateway, since enabling it alone only acts at the next boot. |
| **S18** | Start/restart `fortd` if its binary, config or keys changed (else ensure running). Wait for `READY=1` (`systemctl is-active` + admin-socket `Health`), timeout 120 s, extended for as long as fortd is still `activating` and sending `EXTEND_TIMEOUT_USEC` (migrations and their backups run here, §3.10). |
| **S19** | Start/restart `openshell-gateway` if its binary, `gateway.toml` or env changed. Wait until `http://127.0.0.1:17671/readyz` is 200 and fortd reports `Runtime.info()` ok (via admin socket), timeout 120 s. On failure print the last 50 journal lines of both units and the matching runbook (§3.13). |
| **S20** | Verify the provider-profile catalogue: the gateway reads profiles only from Fort's interceptor (`provider_profile_sources`, R20; `SnapshotProviderProfiles`, doc 07/08). fortd calls `ListProviderProfiles` as the operator principal and checks it equals the set it renders (PRV-007). Nothing is imported with `ImportProviderProfiles`. Timeout 60 s. v0 (M15b2 D3): poll `GetRuntimeInfo` via the admin socket until `connected`, `governed` and no `missing_extensions`, 60 s; the catalogue comparison is `fort doctor`'s. |
| **S21** | Bootstrap admin (§3.11; doc 05 §2.6): if no principal holds `admin` globally, create service account `bootstrap-admin`, bind `admin` globally and write a 24 h token to the invoking user's credential file (context `local`, 0600). The token is never printed (AUTH-009, OPS-013). |
| **S22** | If OIDC/Slack were given: fortd validates OIDC discovery + JWKS fetch and Slack `auth.test`; failures are reported, not fatal. v0 (M15b2 D3, D11): `up` prints a hint to run `fort doctor`. Slack is on only when the three ids and both token files are in place (SPA-330); it prints "Slack is on" then. |
| **S23** | `fort doctor` (all checks except `--deep`'s D19), run against the `install.json` S24 is about to write, not the one on disk. A `fail` stops `up` before S24 with the check's fix; `warn`, `info` and `skip` only print. S23 first sets the `record` word in `up.pending`, which only S24's success removes, so a stopped run counts as unfinished: fix the check and run `sudo fort up` again. |
| **S24** | Write `install.json` (versions, rendered hashes) and print a summary: API address and CA fingerprint (for `fort login` TOFU, AUTH-003), next steps (`fort login`, `fort provider add`, `fort init --example sre`). The first `fort apply` adds agents, which widens, so it is not exempt from O1 (API-013): a person signs in again to confirm it (or pre-approves it with `fort apply --pre-approve` for a CI account). An install with no OIDC issuer has no such sign-in until M08h5 adds the local-account route, so a local account's apply of a widening bundle is refused with `step_up_unavailable`. |

A failure at any step stops `up` with exit 1; re-running continues from the beginning and skips completed work.

### 3.3 Users, groups, directories, permissions

Users: `fort` (runs `fortd`; groups `fort`, `docker`, `fort-icp`), `openshell` (runs the gateway; groups `openshell`, `docker`, `fort-icp`). Both are root-equivalent through `docker` (doc 12).

| Path | Owner:group | Mode | Contents |
|---|---|---|---|
| `/opt/fort/releases/<ver>/bin/` | root:root | 0755 | `fort`, `fortd` |
| `/opt/openshell/releases/<ver>/bin/` | root:root | 0755 | `openshell-gateway` |
| `/etc/fort/` | root:fort | 0751 | search-only for others: the gateway (`openshell`) must read `ca.pem` (M0 baseline B-1) |
| `/etc/fort/fortd.toml` | root:fort | 0640 | no secrets |
| `/etc/fort/ca.pem` | root:root | 0644 | Fort CA certificate (public) |
| `/etc/fort/openshell-gateway.env` | root:root | 0600 | read by systemd (PID 1) only; contains the OTLP bearer |
| `/etc/fort/firewall.nft` | root:root | 0644 | |
| `/etc/fort/secrets/` | fort:fort | 0700 | `slack.app_token`, `slack.bot_token`, `step_up.client_secret` (0600) |
| `/etc/openshell/` | root:openshell | 0751 | search-only for others: fortd (`fort`) must read `tls/ca.pem` and `jwt/{public.pem,kid}` (M0 baseline B-2) |
| `/etc/openshell/gateway.toml` | root:openshell | 0640 | no secrets |
| `/etc/openshell/tls/ca.pem` | root:root | 0644 | OpenShell PKI CA cert (client CA + guest CA) |
| `/etc/openshell/tls/server.pem` | root:root | 0644 | |
| `/etc/openshell/tls/server.key` | openshell:openshell | 0600 | |
| `/etc/openshell/jwt/signing.pem` | openshell:openshell | 0600 | gateway extension-JWT key |
| `/etc/openshell/jwt/public.pem`, `kid` | root:root | 0644 | public; the gate and the interceptor read these to verify extension JWTs (R5, R37) |
| `/var/lib/fort/` | fort:fort | 0750 | `state.db`, `ledger.db` (+ `-wal`, `-shm`) 0600 |
| `/var/lib/fort/keys/` | fort:fort | 0700 | every secret file 0600 (§3.5); `ledger.pub` 0644 |
| `/var/lib/fort/tls/` | fort:fort | 0700 | `api.{pem,key}`, `mcp-gate.{pem,key}` (keys 0600) |
| `/var/lib/fort/backups/` | fort:fort | 0700 | migration backups, last 5 per DB (OPS-009) |
| `/var/lib/fort/install.json` | root:fort | 0640 | |
| `/var/lib/fort/up.pending` | root:root | 0600 | restarts, reloads and Docker holds a failed `up` still owes or made, and the `record` word while S23's checks and S24's write are outstanding; removed at S24 |
| `/etc/systemd/system/{fortd,openshell-gateway,fort-firewall}.service` | root:root | 0644 | the units (§3.7); `systemd-time-wait-sync.service.d/fort.conf` too |
| `/var/lib/openshell/gateway/` | openshell:openshell | 0700 | `openshell.db`, `credentials/key-encryption-key.bin` (systemd `StateDirectory`) |
| `/run/fort/` | fort:fort | 0751 | `admin.sock` (0660 fort:fort) |
| `/run/fort/icp/` | fort:fort-icp | 0750 | `validate.sock`, `audit.sock` (0660 fort:fort-icp) |
| `/var/backups/fort/` | root:root | 0700 | `up` file backups, `backup create` archives |

Owners and modes follow SEC-001/SEC-005 (R25): Fort secrets `fort` 0600, gateway-only secrets `openshell` 0600, the gateway env file root 0600, public certificates and keys 0644. This table is authoritative for every file `fort up` creates (R37).

### 3.4 Installing OpenShell — method **[decision]**

| Option | What it does | Verdict |
|---|---|---|
| `install.sh` | Resolves "latest" unless `OPENSHELL_VERSION` is set, installs the `.deb`, then enables and restarts a **per-user** gateway with `systemctl --user` (`install.sh:928-937`) | Rejected: interactive/user-scoped, starts its own gateway, network fetches we don't pin |
| `.deb` | Installs `/usr/bin/openshell`, `openshell-gateway`, `openshell-prover`, the VM driver, and a **user-scope** unit under `/usr/lib/systemd/user/` (`deploy/deb/control.in:13-17`, `tasks/scripts/package-deb.sh:113-120`); postinst only reloads systemd (`deploy/deb/postinst.sh:18-26`) | Usable but brings an unused user unit and binaries, ties upgrades to dpkg, and offers no side-by-side versions for rollback |
| **Release tarball (recommended)** | `openshell-gateway-<triple>.tar.gz` attached to every release (`docs/about/support-matrix.mdx:61-73`; checksums in `openshell-gateway-checksums-sha256.txt`, `.github/workflows/release-publish.yml:183-187`) | **Chosen.** One binary, verified against a hash compiled into Fort, installed side by side per version, atomic symlink switch for upgrade/rollback, nothing else on the system changes |

We never install the OpenShell CLI on the VM (fortd uses the gateway API with the only operator certificate; an operator CLI would need a second credential). The supervisor and sandbox runtime images are pinned by digest in `gateway.toml` (driver keys `supervisor_image`, `sandbox_runtime_image`; `docs/how-it-works/gateways/configuration.mdx:26-49`), so the gateway never pulls `:latest` or a tag.

Because the upstream `.deb`'s unit is user-scope, we write our own **system** unit (§3.7.2) — the reference unit (`deploy/deb/openshell-gateway.service`) runs `config preflight` and `generate-certs` as `ExecStartPre`; we keep `config preflight` and drop `generate-certs` (we provide all PKI).

### 3.5 Keys, CA and certificates

All generated in-process (`rcgen`, `ed25519-dalek`, `rand_core::OsRng`); never by shelling out to `openssl`.

| File | Type | Generated | Rotation (`up --rotate`) |
|---|---|---|---|
| `keys/ledger.ed25519` | Ed25519 seed (32 B) + `keys/ledger.pub` (public, 0644) | S09 | `ledger`: new key id; old public keys retained in `keys/ledger.pub.d/<kid>.pub` for verification |
| `keys/slack-action.key` | 32 random bytes | S09 | `slack-action`: replace, restart fortd; Slack cards posted before become unpressable (doc 03 §3.7) |
| `keys/a2a.key` | reserved | not created in v0 | post-v0 A2A release (doc 13) |
| `keys/attest.key` | 32 random bytes | S09 | `attest`: replace, restart fortd |
| `keys/otlp.token` | 32 random bytes, base64url (43 chars) | S09 | `otlp`: replace, re-render env file, restart both |
| `keys/token.pepper` | 32 random bytes | S09 | `pepper`: invalidates all local tokens (re-bootstrap) |
| `keys/toolsecrets.kek` | 32 random bytes | S09 | `toolsecrets-kek`: re-seal all tool secrets in one transaction (doc 10) |
| `keys/ca.key`, `/etc/fort/ca.pem` | Fort CA, ECDSA P-256, 10 years, `CN=Fort CA <hostname>`, pathlen 0 | S10 | `ca-leaves` re-issues leaves only; replacing the CA = `--reset-trust` for every CLI (AUTH-003) |
| `tls/api.{pem,key}` | leaf, P-256, 397 days, SAN: api-addr IP, `--api-name`s, hostname; fortd serves the leaf followed by the Fort CA (`/etc/fort/ca.pem`), so the CLI can pin the CA (AUTH-003; owner decision on #109) | S10; fortd auto-renews at < 30 days | automatic |
| `tls/mcp-gate.{pem,key}` | leaf, P-256, 397 days, SAN: `IP:127.0.0.1` only | S10; auto-renew at < 30 days (gateway trusts the CA, no restart needed) | automatic |
| `/etc/openshell/tls/ca.pem` | OpenShell PKI CA, P-256, 5 years; **private key never written** | S11 | `openshell-pki`: write new CA + server + operator certs (and JWT key) in place, restart gateway; the restart restarts every agent (§3.15) and the restarted supervisors get the new guest CA — sandboxes are **not** recreated (M0 L-A10, `spike/evidence/L-A10/`). The running gateway keeps accepting the old operator cert until it restarts (client CA not hot-reloaded) |
| `/etc/openshell/tls/server.{pem,key}` | gateway listener cert, 5 years, SAN `IP:127.0.0.1`, `DNS:localhost` | S11 | with `openshell-pki` |
| `keys/openshell-operator.{pem,key}` | client cert, 5 years, subject `CN=fortd, OU=operator, O=Fort` | S11 | with `openshell-pki` |
| `/etc/openshell/jwt/{signing.pem,public.pem,kid}` | Ed25519 (PKCS#8 PEM), `kid` = first 16 hex of sha256(public key) | S12 | `openshell-pki` also rotates it |

**[decision] Ephemeral OpenShell client CA.** The gateway trusts `client_ca_path` for mTLS users and, with `operator_enabled`, any `OU=operator` certificate is Platform Admin across all workspaces (`configuration.mdx:318-326`). Generating that CA, signing exactly the server and operator certificates, and discarding its private key means no one — including root later — can mint another operator certificate without replacing the CA (a visible, audited change: OPS-007/OPS-008). Cost: renewal is a deliberate `--rotate openshell-pki` every ≤ 5 years (`doctor` warns at 90 days). Recommended.

Extension JWTs (R37): fortd verifies `iss = "openshell-gateway:fort"` (`gateway_id = "fort"`, `configuration.mdx:579`), audiences `urn:openshell:extension:middleware:fort-mcp` and `urn:openshell:extension:interceptor:fort` / `…:fort-audit`, signature with `/etc/openshell/jwt/public.pem` read from disk — not from the gateway's `/.well-known/jwks.json`, because fortd starts before the gateway.

**Recovering an incomplete key set (SPA-453).** `fort up` never repairs a partial or mismatched PKI set by itself: a key without its certificate does not prove nothing was issued under it (deleting `ca.pem` from a working install looks the same), and replacing a CA breaks trust in what it signed. The refusal message names the set, and the operator recovers by hand: stop fortd (`systemctl stop fortd`), move the set's files into `/var/backups/fort/manual-<UTC timestamp>/`, and run `sudo fort up`, which issues the set again. Each row is run against a scratch install by `pki_recovery_steps_work_for_each_set`.

| Set (in the error) | Move aside | Cost |
|---|---|---|
| `fort-ca` | `keys/ca.key`, `/etc/fort/ca.pem`, **and** the API and gate leaves (`tls/api.*`, `tls/mcp-gate.*`): leaves signed by the old CA are refused against a new one (`pki_recovery_of_the_ca_must_move_the_leaves_too`) | a new Fort CA: every CLI user runs `fort login --reset-trust` |
| `api-tls` | `tls/api.pem`, `tls/api.key` | a new API certificate under the same CA; fortd restarts |
| `mcp-gate-tls` | `tls/mcp-gate.pem`, `tls/mcp-gate.key` | a new gate certificate under the same CA; fortd restarts |
| `openshell-pki` | the five files under `/etc/openshell/tls/` and `keys/openshell-operator.*` | a new OpenShell CA; the gateway restarts, which restarts every agent |
| `gateway-jwt` | `/etc/openshell/jwt/{signing.pem,public.pem,kid}` | a new extension-JWT key; the gateway and fortd restart |

`fort up` also refuses, before it touches a key, an installed `fortd.toml` whose `daemon.keys_dir` is not `/var/lib/fort/keys` or whose `secrets.kek_path` is not the default key file, and fortd's own config validation refuses the same in the merged config (TOML, `FORT_*` overrides and drop-ins; `FORT_DEV=1` allows a development keys directory), so the KEK that fortd loads, the rotation and the `toolsecrets.kek.next` barrier are always the same file. At the start of a run `fort up` removes leftover `.<file>.tmp-<16 hex>` temp files beside registry files (and `.toolsecrets.kek.next.tmp-<16 hex>`), regular files only and never `toolsecrets.kek.next` itself, and lists each as `remove`; `--dry-run` lists them without removing. A wildcard `--api-name` (a name containing `*`) is refused.

**Console default and durable choice (SPA-515).** Fresh `fort up` enables the console on `127.0.0.1:7451`, using the existing OIDC flags/recorded issuer. `--no-console` persists off and forgets console settings; ordinary reruns keep it off, and `--console` explicitly re-enables it. Other console flags modify an enabled console without needing a redundant `--console`. An enabled console with missing OIDC refuses before any installer/service mutation and names the existing OIDC flags or `--no-console`; there is no unauthenticated browser bootstrap. All non-loopback TLS and file checks remain unchanged.

**Legacy exception:** old records cannot distinguish default-off from a deliberate old opt-out. A legacy absent/disabled recorded console stays off until `sudo fort up --console` once (with the existing OIDC setup); known-enabled records keep their settings. New `inputs.console_enabled` is optional on read (`null`/absent means old format), omitted when absent on serialization, and always true or false when the new installer writes a record. `inputs.console` still holds settings and paths only; false plus stored console settings is refused as contradictory. An enabled marker without settings uses safe defaults. Direct daemon configuration `console.enabled=false` also disables startup; installer-managed state should be changed with its flags. This follows the owner's [`Decision:` on PR #324](https://github.com/spawningpool/fort/pull/324#issuecomment-6891668860), [coordinator decision 6832930100](https://github.com/spawningpool/fort/pull/324#issuecomment-6832930100) (the legacy rule) and the accepted record seam [6833036824](https://github.com/spawningpool/fort/pull/324#issuecomment-6833036824).

### 3.6 `fort doctor`

Read-only (except `--deep` and `--probe`, which create and delete short-lived sandboxes). Text table by default, `--json` for automation. Exit 0 = no `fail`; exit 1 = at least one `fail` (OPS-011); with `--probe` the exit codes of design/16 §2.3 apply (adds `11` = probe inconclusive). Non-root runs skip checks marked (r).

`--probe` (design/16, TRU-003/TRU-004) runs after the checks below: it calls `SystemService.RunProbe` and prints one row per attempt (`ID FROM TARGET RESULT EVIDENCE`) and the `probe_run` ledger seq and checkpoint seq.

| Id | Check | fail / warn |
|---|---|---|
| D01 | prerequisites (§3.1, re-run) | as §3.1 |
| D02 | versions: running fortd and gateway binaries = `install.json` pair; pair = a manifest-pinned pair | fail on mismatch |
| D03 | **schema versions**: `state.db` and `ledger.db` applied version vs the binary's `schema_state`/`schema_ledger`; pending migrations; newest backup per DB in `/var/lib/fort/backups` | fail if DB newer than binary; warn if no backup exists; fail if a pending migration's database lacks 1.1 × its size + 64 MiB free (R56) |
| D04 | units active: `fort-firewall`, `fortd`, `openshell-gateway`; restart counts in the last hour (r) | fail inactive; warn > 3 restarts |
| D05 | listeners (`ss -ltnp` equivalent): exactly the §A table — 7443 on api-addr, 7444/7417/7449/17670-17672 on 127.0.0.1, 7450 on docker0, `/run/fort/icp/{validate,audit}.sock` and `admin.sock`; nothing on `0.0.0.0`/`::` (ARC-007) | fail |
| D06 | gateway health: `GET 127.0.0.1:17671/readyz` 200; `GetGatewayInfo` via fortd ok; negotiated extensions include `fort-mcp`, `fort`, `fort-audit` | fail |
| D07 | config drift: sha256 of every rendered file = `install.json` (OPS-007) | fail |
| D08 | telemetry off: `OPENSHELL_TELEMETRY_ENABLED=false` in the gateway's effective environment (`/proc/<pid>/environ`, r) (OPS-002) | fail |
| D09 | key/secret file modes and owners (§3.3) (r) (SEC-001/SEC-005) | fail |
| D10 | certificates: expiry of api, mcp-gate (< 14 days fail, < 30 warn), OpenShell PKI and operator cert (< 30 fail, < 90 warn) | |
| D11 | docker0 IP = `install.json` = `host_gateway_ip` in `gateway.toml` = the relay bind | fail |
| D12 | relay up; tool servers: every desired tool server `Healthy` | fail CrashLoop/Failed; warn Unhealthy |
| D13 | firewall: table `inet fort` loaded and identical to `firewall.nft` (r) | fail (warn if `--firewall none` recorded) |
| D14 | disk: free space on `/var/lib`, Docker root; ledger.db size and growth/day (OPS-017) | fail below `ledger.min_free_bytes` (1 GiB; ingest refused, LED-019); warn below `disk.warn_free_bytes` (5 GiB) |
| D15 | ledger: latest checkpoint per stream ≤ 120 s old when the stream had entries; offline-verify the last 1,000 entries of `system`; no `loss` entries in the last 24 h | fail on verify error; warn on loss |
| D16 | stop switch: report active stops (info) | info |
| D17 | identity: at least one global admin; the authorisation set: `fort_degraded{reason="authz_rebuild"}` from `127.0.0.1:7449/metrics` (design/06 §3.16, SPA-492); bootstrap token age (warn > 30 days: move to OIDC); OIDC discovery reachable if configured; Slack Socket Mode connected if configured | fail while that gauge is 1 or the metrics page cannot be read; warn if the line is missing |
| D18 | time sync; warn also when the NTP client is systemd-timesyncd (it steps the clock whenever the offset is large, M0 finding 12) | warn |
| D19 | `--deep`: create canary sandbox `fort-doctor-canary` from the pinned default image with a deny-all policy, wait Ready (≤ 120 s; Landlock/seccomp qualification), attempt egress to `host.openshell.internal:7443` (expect denied), delete | fail |
| D20 | gateway → fortd extension auth: `fort_degraded{reason="gateway_extension_auth"}` from `127.0.0.1:7449/metrics` (design/06 §3.16); gateway journal (r): "extension bearer token has expired" / "extension bearer token is unavailable" (constants in `fort-cli`'s `ops::doctor::fortd`, until a second user moves them to `fort-openshell::render::gateway_messages`) in the last hour; `/etc/openshell/jwt/public.pem` and its `kid` match `signing.pem` (r; a key rotated without restarting fortd, design/07 §4); the gate's JWKS cross-check from the same page (SPA-476): `fort_degraded{reason="gate_jwks_mismatch"}`, `fort_gate_jwks_last_compared_timestamp_seconds` (0 until the first comparison), `fort_gate_jwks_check_failed_total` and `fort_start_time_seconds`, judged against `gate.jwt.jwks_check_interval` (the built-in 10 min when `fortd.toml` cannot be read, which the detail says) | fail while degraded, on a key mismatch, on a JWKS mismatch, when the last JWKS comparison is 3 or more intervals old, when there has been none since fortd started 3 or more intervals ago, or on a malformed JWKS metric; warn if the journal shows the strings in the last hour, if there has been no JWKS comparison yet (a fresh start), or if fortd does not report the JWKS metrics |
| D21 | Docker packages held by `up` (S17) with a pending upgrade (`apt-get -s upgrade` lists them), especially from a `-security` pocket or a runc/containerd fix | warn |
| D22 | console (design/17 §2.3): disabled is info; enabled, `GET /` on `console.listen` (2 s bounds, at most 4 KiB read) answers 200, plain HTTP on loopback or TLS that serves exactly the first certificate of `console.tls_cert` (byte for byte, signatures checked; `tls_cert` unreadable is skip when not root); the ok detail names the redirect URI `<public_url>/auth/callback` | fail if not serving, on another status, or on a TLS failure or another certificate; warn on the "console not built" page |

Example:

```text
$ sudo fort doctor
ID   CHECK                RESULT  DETAIL
D02  versions             ok      fort 0.1.0 / openshell 0.1.9 (pinned pair)
D03  schema               ok      state.db 7/7, ledger.db 3/3; backups: state-6-20261021T101500Z.db, ledger-2-…
D05  listeners            ok      7443@10.0.1.12 7444,7417,7449,17670-17672@127.0.0.1 7450@172.17.0.1
D07  config drift         FAIL    /etc/openshell/gateway.toml sha256 differs from install.json (run: fort up)
...
schema: state.db 7/7, ledger.db 3/3 (applied/supported)
1 failed, 0 warnings
```

The schema line prints on every run, even when D03 fails (`unreadable` for a database that cannot be read). `--json` prints one object:

```json
{"checks":[{"id":"D07","check":"config drift","result":"fail","detail":"…","fix":"…"}],
 "schema":{"state":{"applied":7,"supported":7},"ledger":{"applied":3,"supported":3}},
 "failed":1,"warnings":0}
```

`result` is `ok`, `warn`, `fail`, `info` or `skip`; `applied` is `null` for a database that cannot be read. A check that cannot run is `fail` (fail closed). Doctor reads both databases with fort-store's read-only opener, which never creates, migrates or writes a database (reading a WAL database while fortd is stopped may create SQLite's empty `-wal` and `-shm` side files, with the database file's owner and mode). It reads each database's applied version on its own, so one that cannot be opened never hides the other's (M15d Q8). D12, D16 and D17 read `state.db` alone and run whenever it opens, so a damaged or missing `ledger.db` shows as unreadable in D03 without hiding them; with no readable `state.db` they fail with the open error. It reaches fortd through the CLI's connection: the admin socket as root, the context's token otherwise; without either, the fortd checks fail rather than skip. Row notes (M15d):

- **D04:** restarts are the `Scheduled restart job` lines in `journalctl -u <unit> --since -1h` (r). The query is bounded (`--grep`, `--output cat`, `--lines 2000`) and the runner keeps only those lines, as D05 does for its three sockets in `ss -Hlx` and D21 for the held packages' `Inst` lines: a long output on a busy host never fails a check (SPA-618). A read that cannot be made (a timeout, a failed `journalctl`, one line or the kept lines over 1 MiB) fails the check with the reason; it never passes.
- **D05:** each Unix socket must be listening (`ss -Hlx`), not just present on disk.
- **D12:** the relay itself is covered by D05's `7450@docker0` listener; the state comes from `state.db` (`Unhealthy` warn, `CrashLoop`/`Failed` fail); without it, from `ListToolServers`, where both fold into `FAILED` (fail, "run as root for the exact state").
- **D13:** `nft list table inet fort` and `firewall.nft`'s table compared after dropping comments and handles, collapsing whitespace, sorting sets and mapping `meta skuid "<name>"` to its uid.
- **D14:** free space is measured on the directories of `store.state_db` and `store.ledger_db` and on Docker's `DockerRootDir`; growth per day is the lifetime average (`ledger.db` size ÷ days since the first ledger entry), labelled as such; the `fort_disk_free_bytes` metric is fortd's own 5 s `statvfs` of the state volume and of the ledger volume (two series, `volume="state"` and `volume="ledger"`, each with the directory as `path`); while a read fails that series keeps its last good value (never 0), and a series prints nothing before its first good one.
- **D15:** fortd verifies the last 1,000 `system` entries (`VerifyRange`, read-only; an export would append `ledger_exported`); the independent check stays `fort ledger export` then `fort ledger verify` (M15d Q6). A suspected rollback (SEC-007) keeps D15 failing until an operator runs `fort ledger accept-heads` on the admin socket: fortd commits a signed `ledger_heads_accepted` entry, covers it with a checkpoint of `system`, then saves the current heads and clears the flag in one transaction; the saver resumes without a restart.
- **D16:** active stops come from `state.db`; no RPC lists them yet.
- **D17:** admin holders come from `state.db` (RBAC-007's query); the authorisation part fails while fortd's last authorisation rebuild failed (the previous set is active and handouts are refused, design/05 §3.10) or when the metrics page cannot be read, and warns when the line is missing (an older fortd); Slack reports `ok` when not configured and `warn` when configured, since fortd does not report its connection yet (M15d Q3).
- **D20:** a missing `fort_degraded{reason="gateway_extension_auth"}` line warns (an unknown state); not root, the row says which parts were skipped (as D04 does).
- **D19:** `--deep` fails with "not available in this release" until a canary RPC exists (M15d Q1).

### 3.7 systemd units

#### 3.7.1 `/etc/systemd/system/fortd.service`

```ini
[Unit]
Description=Fort control plane (fortd)
Documentation=https://github.com/getfort/fort
Requires=docker.service fort-firewall.service
After=network-online.target docker.service fort-firewall.service
Wants=network-online.target
Before=openshell-gateway.service
StartLimitIntervalSec=300            # [Unit] only: systemd ignores StartLimit* under [Service]
StartLimitBurst=10

[Service]
Type=notify
NotifyAccess=main
User=fort
Group=fort
SupplementaryGroups=docker fort-icp
ExecStart=/opt/fort/current/bin/fortd --config /etc/fort/fortd.toml
WatchdogSec=30
TimeoutStartSec=300
TimeoutStopSec=30                      # rendered as daemon.shutdown_timeout + 5 s (default 25 s + 5 s); OPS-003
Restart=always
RestartSec=2s
RestartPreventExitStatus=78
RuntimeDirectory=fort
RuntimeDirectoryMode=0751
StateDirectory=fort
StateDirectoryMode=0750
UMask=0077
LimitNOFILE=65536
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ReadWritePaths=/var/lib/fort /run/fort
ReadOnlyPaths=/etc/fort /etc/openshell/jwt/public.pem /etc/openshell/jwt/kid /etc/openshell/tls/ca.pem
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
```

- `Type=notify`: `READY=1` only after migrations, stores loaded, stops/grants loaded, and the gate (`:7444`), OTLP (`:7417`) and interceptor sockets are bound (OPS-003; architecture §F7). The API (`:7443`) and relay bind before READY too but do not gate it. After the listeners are bound, `READY=1` also waits for the start-up task (the leftover probe cleanup, the reconciler's start and the tool-container adoption), at most 60 s and not while the OpenShell runtime is unreachable (the gateway starts only after READY, §3.7.2): "ready" means the reconciler is serving, never "about to" (M18d run 10).
- Watchdog (OPS-012): fortd sends `WATCHDOG=1` every `WatchdogSec/2` (15 s for `WatchdogSec=30`) **only if** each of these loops has reported progress within the last 15 s: gate request executor, ledger writer, OTLP receiver, interceptor server, approvals expiry timer; a `state.db` write finishes in under 1 s; and the reconciler is healthy (design/06 §3.2 step 15). Not under systemd (no `WATCHDOG_USEC`, or another `WATCHDOG_PID`) the task does not run. A wedged loop stops the pings → systemd kills and restarts within 30 s.
- Exit 78 (invalid config, schema newer than binary, KEK/attest key unreadable with wrong mode) is not restarted (prevents a hot loop); `doctor` explains.
- `TimeoutStartSec=300` covers start-up without migrations. During pre-migration backups and migrations fortd sends `EXTEND_TIMEOUT_USEC` (each time for the next 120 s) while the work runs; fortd extends every 60 s, only while the work makes progress (M08i3): after a check or analyze report 120 s of silence is a stall; after a space, copy or migration report, or when the ledger backup check returns, the next stage is silent, so it gets a budget of `max(10 min, database size / 5 MiB/s)` taken from the copy (about 100 min for a 30 GB ledger against the 28 min measured). Recommended for M08i: extend only while it makes progress (pages copied, pages checked, entries verified), so a hung step cannot keep fortd `activating` forever — whether to add a hard cap (a new exit reason) is left to M08i with a measured rate; `fort up` S18 and `fort upgrade` U8 print the progress so a large ledger does not hit it (owner decision 2026-10-28, M0 finding 14; M0 L-L8 measured ≈ 67 min for a 30 GB backup with the full `integrity_check`, which the ledger backup no longer uses).
- `TimeoutStopSec` is never written by hand: the renderer derives it from `fortd.toml` as `daemon.shutdown_timeout + 5 s`, so systemd never SIGKILLs the daemon inside its orderly shutdown (design/06 §3.3) and `daemon_stop` plus the forced checkpoints are always sealed; `fort-config` rejects a config where `shutdown_timeout + 5 s` exceeds the rendered value (`ops_003_shutdown_fits_timeout`).

#### 3.7.2 `/etc/systemd/system/openshell-gateway.service`

```ini
[Unit]
Description=OpenShell gateway (managed by Fort)
Documentation=https://github.com/NVIDIA/OpenShell
Requires=docker.service
Wants=fortd.service network-online.target
After=network-online.target docker.service fortd.service time-sync.target

[Service]
Type=simple
User=openshell
Group=openshell
SupplementaryGroups=docker fort-icp
EnvironmentFile=/etc/fort/openshell-gateway.env
Environment=OPENSHELL_GATEWAY_CONFIG=/etc/openshell/gateway.toml
Environment=XDG_STATE_HOME=/var/lib
Environment=XDG_CONFIG_HOME=/var/lib/openshell/.config
ExecStartPre=/opt/openshell/current/bin/openshell-gateway config preflight
ExecStart=/opt/openshell/current/bin/openshell-gateway
Restart=always
RestartSec=5s
TimeoutStopSec=30
StateDirectory=openshell/gateway
StateDirectoryMode=0700
UMask=0077
LimitNOFILE=65536
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=full
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes

[Install]
WantedBy=multi-user.target
```

- `After=time-sync.target` (M0 finding 12, owner decision 2026-10-28, M0 sign-off): time-sync.target is passive, so the unit only orders after it; the wait unit `fort up` enables in S17 is what makes it wait for a synchronised clock, so the large first NTP step after boot cannot happen while the gateway holds a credential (§3.13.7). `chrony-wait.service` gives up after about 180 s and the gateway then starts anyway; `systemd-time-wait-sync.service` waits without limit, so `up` installs a drop-in `TimeoutStartSec=180` for it.
- `After=fortd` + `Wants=fortd` (architecture §A): when both start in one transaction, the gateway starts only after fortd is READY, so the gateway's startup `Describe` calls succeed (it refuses to start otherwise; extension-points §2). If fortd is down, the gateway fails `Describe`, exits, and systemd retries every 5 s until fortd is back (runbook §3.13.2).
- `XDG_STATE_HOME=/var/lib` places the gateway DB at `/var/lib/openshell/gateway/openshell.db` (`configuration.mdx:22`; `crates/openshell-core/src/paths.rs:56-58`) and the credential KEK at `/var/lib/openshell/gateway/credentials/key-encryption-key.bin` (`crates/openshell-driver-db-credstore/src/lib.rs:484-493`).
- Hardening is deliberately lighter than fortd's (`ProtectSystem=full`, not `strict`): the Docker driver writes boundary state under its state directory and talks to the Docker socket. Confirmed in M0: the gateway runs as `openshell` under this unit unchanged and creates, starts and deletes sandboxes (L-A2; arm64, x86_64 confirmed in phase 2); further tightening is post-v0.
- No `BindsTo=fortd`: an fortd restart must not restart the gateway (sandboxes and model traffic keep working; governed tool calls fail closed meanwhile).

#### 3.7.3 `/etc/systemd/system/fort-firewall.service`

```ini
[Unit]
Description=Fort host firewall rules
Before=fortd.service openshell-gateway.service
After=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/fort/firewall.nft
ExecStop=/usr/sbin/nft delete table inet fort

[Install]
WantedBy=multi-user.target
```

### 3.8 Rendered configuration files

#### 3.8.1 `/etc/openshell/gateway.toml` (complete; every key we set)

Schema version 2 (`crates/openshell-server/src/config_file.rs:37`, unknown fields rejected). Values in `<…>` are filled by `up`.

```toml
# Managed by `fort up` — edits are detected as drift (OPS-007). Change via fort, not by hand.
[openshell]
version = 2

[openshell.gateway]
name                              = "fort"
bind_address                      = "127.0.0.1:17670"
health_bind_address               = "127.0.0.1:17671"
metrics_bind_address              = "127.0.0.1:17672"
log_level                         = "info"
compute_driver                    = "docker"
image_preparation_timeout_seconds = 1800
policy_validation_failure_mode    = "fail_closed"     # never retain_last_valid (doc 12)
enable_loopback_service_http      = false
enable_websocket_tunnel           = false
disable_tls                       = false
guest_tls_ca                      = "/etc/openshell/tls/ca.pem"   # supervisors verify the gateway with this
provider_profile_sources          = [ { type = "interceptor", name = "fort" } ]       # Fort's catalogue only (R20, doc 08 §2.5, PRV-007)

[openshell.gateway.tls]
cert_path      = "/etc/openshell/tls/server.pem"
key_path       = "/etc/openshell/tls/server.key"
client_ca_path = "/etc/openshell/tls/ca.pem"          # only the operator cert chains to it (OPS-008)

[openshell.gateway.auth]
allow_unauthenticated_users = false

[openshell.gateway.mtls_auth]
enabled          = false     # no mTLS users (R2, SEC-008)
operator_enabled = true      # only fortd's OU=operator certificate authenticates

[openshell.gateway.gateway_jwt]
signing_key_path = "/etc/openshell/jwt/signing.pem"
public_key_path  = "/etc/openshell/jwt/public.pem"
kid_path         = "/etc/openshell/jwt/kid"
gateway_id       = "fort"
ttl_secs         = 3600       # sandbox session credentials expire; omission would mint exp=0 tokens (configuration.mdx:334)

[openshell.gateway.credential_storage]
key_encryption_key_path = "/var/lib/openshell/gateway/credentials/key-encryption-key.bin"   # M0 L-A3: accepted; the gateway creates the 32-byte KEK here (openshell 0600) on first start

[openshell.gateway.otlp]
service_name = "openshell-gateway"
# no `endpoint` key: trace export stays off; only OCSF logs are exported

[openshell.gateway.otlp.ocsf]
enabled  = true
endpoint = "http://127.0.0.1:7417"   # supervisors (host netns) push here too; bearer from OTEL_EXPORTER_OTLP_LOGS_HEADERS

# ── Gateway interceptors (doc 07 owns the binding list and values, R39; shape fixed here) ───────
# Two registrations because one binding cannot be both validate/fail_closed and post_commit
# (post_commit must be fail_open per binding: crates/openshell-gateway-interceptors/src/plan.rs:690,842)
# and strict binding policies forbid two bindings for the same RPC (plan.rs:577).
[[openshell.gateway.interceptors]]
name                     = "fort"
grpc_endpoint            = "unix:///run/fort/icp/validate.sock"
audience                 = "urn:openshell:extension:interceptor:fort"
order                    = 0
failure_policy           = "fail_closed"
binding_policy           = "exact"
timeout                  = "500ms"
max_response_bytes       = 1048576            # fits the provider-profile snapshot (R39)
max_patches              = 0                  # no modify_operation in v0 (doc 07 D8)
allow_insecure_transport = false

  # validate only, on every interceptable write (crates/openshell-gateway-interceptors/src/routes.rs:17-43)
  [[openshell.gateway.interceptors.bindings]]
  rpc = "openshell.v1.OpenShell/CreateSandbox"
  phases = ["validate"]
  failure_policy = "fail_closed"
  # one table each, phases = ["validate"], failure_policy = "fail_closed", for:
  #   DeleteSandbox, AttachSandboxProvider, DetachSandboxProvider, CreateSshSession, RevokeSshSession,
  #   ExposeService, DeleteService, CreateProvider, UpdateProvider, DeleteProvider,
  #   ConfigureProviderRefresh, RotateProviderCredential, DeleteProviderRefresh,
  #   ImportProviderProfiles, UpdateProviderProfiles, DeleteProviderProfile, UpdateConfig,
  #   SubmitPolicyAnalysis, ApproveDraftChunk, RejectDraftChunk, ApproveAllDraftChunks,
  #   EditDraftChunk, UndoDraftChunk, ClearDraftChunks
  # (the renderer emits all 25 tables literally; abbreviated here only for reading)
  # The same registration serves the provider-profile catalogue (providerProfiles = true in its
  # Describe manifest, SnapshotProviderProfiles; R20, doc 07, doc 08 §2.5).

[[openshell.gateway.interceptors]]
name                     = "fort-audit"
grpc_endpoint            = "unix:///run/fort/icp/audit.sock"
audience                 = "urn:openshell:extension:interceptor:fort-audit"
order                    = 10
failure_policy           = "fail_open"          # required for post_commit; observational only (ICP-003)
binding_policy           = "exact"
timeout                  = "500ms"
max_response_bytes       = 1048576
max_patches              = 0
allow_insecure_transport = false
  # one table each, phases = ["post_commit"], failure_policy = "fail_open", for the 12 audited RPCs
  # (doc 07 §2.3, ICP-007): CreateSandbox, DeleteSandbox, UpdateConfig, CreateProvider, UpdateProvider,
  #   DeleteProvider, ImportProviderProfiles, UpdateProviderProfiles, DeleteProviderProfile,
  #   ConfigureProviderRefresh, RotateProviderCredential, DeleteProviderRefresh

# ── Supervisor middleware (doc 02) ──────────────────────────────────────────────────────────────
[[openshell.supervisor.middleware]]
name                     = "fort-mcp"
grpc_endpoint            = "https://127.0.0.1:7444"        # reachable from gateway and host-netns supervisors
tls_ca_cert_path         = "/etc/fort/ca.pem"              # certificate-only PEM (configuration.mdx:556)
audience                 = "urn:openshell:extension:middleware:fort-mcp"
allow_insecure_transport = false
max_payload_bytes        = 1048576
timeout                  = "500ms"

# ── Docker driver ───────────────────────────────────────────────────────────────────────────────
[openshell.drivers.docker]
socket_path             = "/var/run/docker.sock"
grpc_endpoint           = "https://127.0.0.1:17670"        # host-mode supervisors call back over loopback
supervisor_network_mode = "host"
host_gateway_ip         = "<docker0 IPv4, e.g. 172.17.0.1>" # rebinds host.openshell.internal (doc 10 §3.9)
sandbox_label           = "fort"
default_image           = "<manifest openshell.images.default_image>"
image_pull_policy       = "if_not_present"
sandbox_runtime_image   = "<manifest openshell.images.sandbox_runtime>"
supervisor_image        = "<manifest openshell.images.supervisor>"
allow_driver_config     = false
enable_bind_mounts      = false
sandbox_pids_limit      = 2048
# app_armor_profile omitted: Docker applies its default profile (docker-default, enforce) to the workload;
# the canary qualifies under it with landlock hard_requirement (M0 L-A5; arm64, x86_64 confirmed in phase 2)
```

Notes from M0:

- `openshell-gateway config preflight` reports an unreadable file as `category=malformed … migrate it` (baseline B-1); check modes (§3.3) before reading it as a schema problem. Preflight does not check that registered extensions are reachable — that fails only at start (L-A6, §3.13.2).
- The provider-profile catalogue comes only from the `fort` registration (L-F10). **An empty snapshot, or one invalid profile id, makes every `CreateSandbox` fail** (`FAILED_PRECONDITION` "returned no profiles" / "provider profile source 'interceptor/fort' is invalid"; L-F10, L-I3), so fortd always serves ≥ 1 valid profile (design/08 §2.5, §2.6). No refresh interval is set, so every catalogue read calls the interceptor (~4 reads/min per running sandbox, p50 < 1 ms).
- A sandbox policy without a `filesystem` section cannot exec its entrypoint (EACCES), and OpenShell does not add the baseline paths itself; the compiler always emits them (design/06 §3.12.3, RTM-012; L-A5, L-F4). This applies to the `doctor --deep` canary too.

Not set (built-in defaults kept, stated here so nothing is implicit): `oidc` (no gateway OIDC; only the operator cert talks to the gateway), `ocsf_log` (JSONL off; OTLP is the evidence path), `grpc_rate_limit_*` (off; single client), `ssh_session_ttl_secs` (default; SSH sessions are only created by fortd and are interceptable), `config_delivery_mode` (release default), `server_sans` (we supply the cert), `credential_drivers` (default encrypted DB), `database_*` (SQLite defaults), `[openshell.supervisor] isolation_backends` (none).

#### 3.8.2 `/etc/fort/openshell-gateway.env`

```sh
# Managed by `fort up`. Mode 0600 root:root (read by systemd only).
OPENSHELL_TELEMETRY_ENABLED=false
OTEL_EXPORTER_OTLP_LOGS_HEADERS=authorization=Bearer%20<contents of /var/lib/fort/keys/otlp.token>
OTEL_EXPORTER_OTLP_LOGS_TIMEOUT=5000
```

- `OPENSHELL_TELEMETRY_ENABLED=false` (OPS-002): telemetry is on by default and posts to `events.telemetry.data.nvidia.com` (`crates/openshell-core/src/telemetry.rs:27,294`).
- The OCSF collector headers are also delivered to every supervisor with its launch credentials, never through the sandbox environment (`configuration.mdx:464`). OTEL header values are percent-encoded, hence `%20`; the exporter decodes it and the gateway and every supervisor send `authorization: Bearer <token>` (M0 L-H1; arm64; supervisors confirmed on x86_64 in phase 2).
- Nothing else: no `OTEL_EXPORTER_OTLP_*_ENDPOINT` (ignored by OpenShell anyway, `configuration.mdx:516`), no image overrides (they are in TOML).

#### 3.8.3 `/etc/fort/fortd.toml`

Schema owned by `fort-config` (doc 06); `up` renders these keys. Defaults for sections owned by other docs are theirs; listed so the rendered file is complete.

`up` also renders three keys from flags (SPA-435), never from a hand edit (a hand edit is drift, OPS-007, and the next `up` writes the file again):
- `step_up.oidc.client_id` from `--step-up-client-id`;
- `step_up.oidc.client_secret_path` while `--step-up-client-secret-file` has installed `/etc/fort/secrets/step_up.client_secret`;
- `ledger.retention.max_age_days` from `--ledger-retention-days`.

The secret is copied into `/etc/fort/secrets`, as the Slack tokens are. That differs on purpose from the console's `console.oidc.client_secret_file`, which records the operator's own path. A new or replaced secret restarts `fortd`, which reads it only at start-up. `--no-step-up-client-secret` removes it, and warns that browser step-up for the configured issuer stops working (that includes the confirmation of an apply that widens, O1).

```toml
# Managed by `fort up`. Key names are owned by the doc that owns each section (R37; doc 06 §5).
[daemon]                            # doc 06
data_dir = "/var/lib/fort"
run_dir  = "/run/fort"

[log]                               # doc 06
format = "json"                     # journald; "text" for dev
level  = "info"

[store]                             # doc 06
state_db     = "/var/lib/fort/state.db"
ledger_db    = "/var/lib/fort/ledger.db"
backups_dir  = "/var/lib/fort/backups"
backups_keep = 5                    # per database (OPS-009)

[api]                               # doc 06
listen       = "<api-addr>:7443"
tls_cert     = "/var/lib/fort/tls/api.pem"
tls_key      = "/var/lib/fort/tls/api.key"
ca_cert      = "/etc/fort/ca.pem"
admin_socket = "/run/fort/admin.sock"

[metrics]                           # doc 06
listen = "127.0.0.1:7449"           # Prometheus text, unauthenticated, loopback only (R23, §3.14)

[gate]                              # doc 02
listen               = "127.0.0.1:7444"
tls_cert_path        = "/var/lib/fort/tls/mcp-gate.pem"
tls_key_path         = "/var/lib/fort/tls/mcp-gate.key"
jwt.public_key_path  = "/etc/openshell/jwt/public.pem"
jwt.kid_path         = "/etc/openshell/jwt/kid"
jwt.issuer           = "openshell-gateway:fort"

[attest]                            # doc 02
key_path = "/var/lib/fort/keys/attest.key"

[interceptor]                       # doc 07
socket                 = "/run/fort/icp/validate.sock"
audit_socket           = "/run/fort/icp/audit.sock"
socket_group           = "fort-icp"
gateway_jwt_public_key = "/etc/openshell/jwt/public.pem"
gateway_id             = "fort"

[ledger]                            # doc 04
key_path = "/var/lib/fort/keys/ledger.ed25519"

[ledger.otlp]                       # doc 04
listen     = "127.0.0.1:7417"
token_path = "/var/lib/fort/keys/otlp.token"

[openshell]                         # doc 06 (Runtime adapter)
endpoint        = "https://127.0.0.1:17670"
tls_server_name = "localhost"
ca_cert         = "/etc/openshell/tls/ca.pem"
client_cert     = "/var/lib/fort/keys/openshell-operator.pem"
client_key      = "/var/lib/fort/keys/openshell-operator.key"
docker0_ip      = "<docker0 IPv4>"

[toolhost]                          # doc 10 §5 (defaults)
subnet = "172.30.0.0/24"
[relay]                             # doc 10 §5; bind = "docker0:7450"
[secrets]                           # doc 10 §5
kek_path = "/var/lib/fort/keys/toolsecrets.kek"

[auth]                              # doc 05
# token pepper: /var/lib/fort/keys/token.pepper (fixed path)
[[auth.oidc.issuers]]               # only when --oidc-issuer was given
name      = "default"
issuer    = "<--oidc-issuer>"
client_id = "<--oidc-client-id>"
audience  = "<--oidc-audience or client id>"
groups_claim = "<--oidc-groups-claim or groups>"
default   = true

[slack]                             # doc 03; enabled iff the three ids and both token files are in place
enabled         = <true|false>
app_token_path  = "/etc/fort/secrets/slack.app_token"
bot_token_path  = "/etc/fort/secrets/slack.bot_token"
action_key_path = "/var/lib/fort/keys/slack-action.key"

[console]                           # design/17 §5; resolved state is written explicitly
enabled           = <true|false>    # fresh default true; persisted opt-out/legacy off false
listen            = "<--console-listen>"           # default 127.0.0.1:7451
public_url        = "<--console-public-url>"
tls_cert          = "<--console-tls-cert>"         # under /etc/fort, readable by fort
tls_key           = "<--console-tls-key>"          # fort-owned, 0600
environment_name  = "<--console-environment-name>"
[console.oidc]
client_id         = "<--console-oidc-client-id>"
client_secret_file = "<--console-oidc-client-secret-file>"   # fort-owned, 0600, one line

Before any step runs, `fort up` checks the console files as `fortd` would open them: a
`systemd-run --uid=fort --gid=fort` probe with `fortd.service`'s own sandbox properties runs
`test -r` on each; a failed or unrunnable probe refuses (exit 3, nothing changed). The TLS key and
the client secret must also be regular files owned by `fort`, mode 0600 (SEC-001).

[disk]                              # this doc (OPS-017)
warn_free_bytes     = 5368709120    # 5 GiB: metric + doctor warn; the gate's disk rule is LED-019
check_interval_secs = 10
```

### 3.9 Firewall (`/etc/fort/firewall.nft`) and network guidance

Narrow rules in our own table; nothing else on the host changes (OPS-016).

```nft
#!/usr/sbin/nft -f
table inet fort
delete table inet fort
table inet fort {
  chain input {
    type filter hook input priority filter - 10; policy accept;
    # replies to connections the host opened (fortd → tool containers) — must come first (M0 L-J2)
    ct state established,related accept
    # Fort-internal ports: loopback only (the host-netns supervisor reaches docker0:7450 via lo)
    iifname != "lo" tcp dport { 7444, 7417, 7449, 7450, 17670, 17671, 17672 } drop
    # tool containers may not reach any host service
    iifname "arc-tools0" drop
  }
  chain forward {
    type filter hook forward priority filter - 10; policy accept;
    # tool containers may not reach cloud instance metadata / link-local
    iifname "arc-tools0" ip daddr 169.254.0.0/16 drop
  }
  chain output {
    type filter hook output priority filter - 10; policy accept;
    # only fortd (uid fort) may open connections to tool containers
    ip daddr <tools_subnet> ct state new meta skuid != "fort" drop
  }
}
```

Coexistence with Docker 28's rules on Ubuntu 24.04 (iptables-nft): our base chains are separate and only drop; a drop in any base chain at a hook is final. Confirmed in M0 (L-J1: the table survives `systemctl restart docker`, Docker networking intact, our drops effective; arm64, x86_64 confirmed in phase 2) and covered by e2e (doc 10 §7 item 3).

M0 findings behind the rules (`spike/evidence/L-J2/`, `L-D2/`):

- Without `ct state established,related accept` first, `iifname "arc-tools0" drop` also drops the replies to fortd's own connections into the tools subnet, so fortd cannot reach any tool server (L-J2; fixed rule set verified: `spike/config/firewall-fixed.nft` at tag `m00-spike-tools`). With it, tool containers are dropped on every host listener on docker0 and `arc-tools0` addresses (7443/7444/7417/7449/7450/17670–17672/22) and on `169.254.169.254` (the metadata case is re-checked on GCP in phase 2).
- Supervisor→relay connections arrive with iif `lo`, but Docker's `POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE` rewrites their source to the host's primary address (L-D2). The input rule is interface-based, so it is unaffected; the relay accepts any local host address as peer (doc 10 §3.7 step 1).

Operator guidance (printed by `up`, in the install docs):

- Cloud security group / NSG: inbound **only** TCP 7443 from operator and CI CIDRs, and SSH as your policy requires. Nothing else needs inbound access (Slack uses Socket Mode; OIDC is device flow; no webhooks).
- Outbound: OIDC issuer, `slack.com`/`wss-*.slack.com`, configured LLM provider hosts, the provider-refresh endpoints the **gateway** calls (AWS STS `sts.<region>.amazonaws.com` for Bedrock assume-role, Google OAuth `oauth2.googleapis.com` for Vertex; R21, doc 08), image registries (`ghcr.io`, `nvcr.io`, customer registries), GitHub releases (install/upgrade only; air-gapped installs use `--openshell-tarball`/`--images-dir`). With ARC-006, nothing else is contacted.
- Default `--api-addr` is the private IPv4 of the default-route interface (R24; reachable inside the VPC, never `0.0.0.0`; ARC-007); fortd's own built-in default is `127.0.0.1:7443`. Use `--api-addr 127.0.0.1` with SSH port forwarding for the most locked-down setup.

### 3.10 Migrations at startup (OPS-004, OPS-009; engineering-standards §3)

```text
fortd start:
  for db in [state, ledger]:
      open (WAL, foreign_keys=ON, busy_timeout 5 s)
      applied = max(_sqlx_migrations.version); shipped = embedded max
      if applied > shipped: log error "database schema <applied> newer than this binary (<shipped>)"; exit 78
      if applied < shipped:
          need = file size × 1.1 + 64 MiB; if free(/var/lib/fort) < need: exit 78 "no space for pre-migration backup"
          dst = /var/lib/fort/backups/<db>-<applied>-<UTC yyyymmddThhmmssZ>.db
          VACUUM INTO dst  (consistent snapshot incl. WAL; via fort-store)      ; fsync dst
          verify: open dst read-only; state.db: PRAGMA integrity_check = ok;
                  ledger.db: PRAGMA quick_check = ok and the hash chains + checkpoints re-verify (M0 finding 14);
                  recommended for M08i: one sequential scan keeping a running head per stream, which also
                  asserts every stream's seq is contiguous and unique (store SQL stays free of rowid, ARC-016)
          throughout the backup, this check and the migrations: sd_notify(EXTEND_TIMEOUT_USEC=…) every 60 s
          prune: keep newest 5 files matching <db>-*.db
          apply each pending migration in its own transaction (sqlx::migrate!)
          ledger (after ledger.db is open): system `schema_migrated {db, from, to, backup: dst}`
  then: load state, bind listeners, READY=1
```

- No listener is bound before migrations finish (OPS-004).
- Downgrades are not supported. Rollback = stop, restore the pre-migration backup, start the previous binary (§3.15.3).
- `doctor` D03 shows applied/shipped versions and the newest backup per DB.
- **Ledger size (R56).** At the reference load `ledger.db` grows about 33 GB/year (design/15 §6.1). A pre-migration `VACUUM INTO` of it needs that much free space again and start-up time, during which the gate is down and governed calls fail closed. Measured on the reference disk (M0 L-L8, GCP pd-balanced 120 GB, cold cache, 29.99 GB file): `VACUUM INTO` 255 s (117 MB/s; raw disk 182 MB/s) and `PRAGMA integrity_check` of the copy **about 63 min** (a test table with one secondary index — the real `entries` table has nine, so slower; default 4 KiB pages and Python's default ~2 MiB page cache; the slow part is presumably the index cross-check's random reads; a larger `cache_size` was not tried), so the ledger backup now uses `PRAGMA quick_check` plus a re-verification of its hash chains and checkpoints instead (owner decision 2026-10-28, M0 finding 14). Neither was timed in M0; the recommended re-verification is one sequential scan (the slow part of `integrity_check` was its index cross-check), and M08i's acceptance times both on a 30 GB fixture. Ledger migrations are therefore rare and announced in the release notes; `doctor` D03 and `fort upgrade` (U2) check free space ≥ 1.1 × the database size + 64 MiB for every database a pending migration touches, before anything is stopped. The exit-78 rule above stays as the last line of defence.

### 3.11 Bootstrap admin and first token (OPS-013)

`up` S21 calls `fort admin bootstrap` over `/run/fort/admin.sock` (AUTH-004 peer check: root). The procedure is doc 05 §2.6 (R38):

1. If any principal holds role `admin` with scope `global` → print "admin exists" and do nothing.
2. Else, via the socket: `CreateServiceAccount{name: "bootstrap-admin"}` → `BindRole{service_account, admin, global}` → `IssueToken{ttl: 24h, description: "bootstrap"}`; the ledger records `system` `identity_changed {change: bootstrap_admin_created, principal_id, token_id, expires_at_ms}` (via the outbox, RBAC-006).
3. The token is written only to the **invoking user's** credential file for context `local` (`$SUDO_UID`'s home when run under sudo, else root's), mode 0600, owned by that uid, with the CA fingerprint read locally. It is never printed to stdout, stderr or the journal (AUTH-009). Only the argon2id hash is stored.
4. `up` prints the credential file path and the next steps: configure `[[auth.oidc.issuers]]`, `fort login`, bind a user or IdP group to `admin` (`fort role bind admin --oidc <issuer-name>/<subject> --scope global`), then `fort identity sa delete bootstrap-admin`. `fort up --reissue-bootstrap-token` revokes the old token and repeats step 2–3.

**With local accounts (`--local-auth`, design/18 §6).** S21 does not create `bootstrap-admin` and issues no token. It stages the first administrator through `LocalAdminService.StageLocalAccount` (the server answers `ADMIN_EXISTS` when any global administrator exists, and nothing is written), writes the one-time password to `~/.config/fort/local-accounts/<username>.json` as the invoking user, then calls `FinalizeLocalDelivery`; only the file's path, the sign-in address and the expiry are printed. `--reissue-bootstrap-token` and `fort admin bootstrap` refuse in this mode; `sudo fort admin local reset <principal-id>` is the recovery, and runs under the lifecycle lock even while `up.pending` is set. `--dry-run` prints the S21 item and makes no call.

**Cloud handoff (M25e, design/18 §6).**
- **`--local-delivery handoff --local-handoff-dir <dir>`** makes S21 write the password to a root-only file in that directory instead of the invoking user's file. It does not finalise; a cloud adapter publishes the file and then runs `sudo fort admin local finalize <principal-id> --epoch <n>`.
- **Resume.** A rerun after an interruption resumes from a valid file without restaging.
- **The deferred base install.** `--local-auth --no-console` on an install with no local mode recorded skips S21. It renders local sign-in off and records no local mode, and S23's no-admin row warns for that run only. The console run that follows creates the administrator.

The bootstrap service account cannot complete approvals (no step-up method, APR-001), which is intended; single-operator installs keep applying bundles with it (or a CI service account) so a human can approve (**[decision] O2**). The human who pre-approves a widening apply cannot approve that agent's calls either (APR-003), so an approval after a widening needs a second person.

### 3.12 macOS developer path (not supported in v0; sketch for later)

- Docker Desktop ≥ 4.x with Engine ≥ 28 and "host networking" enabled, Apple Silicon only (upstream publishes `openshell-gateway-aarch64-apple-darwin`).
- `fort up --dev` (macOS only): installs into `~/Library/Application Support/Fort/`, runs both processes as launchd user agents (`~/Library/LaunchAgents/dev.fort.{fortd,openshell-gateway}.plist`), no firewall step, no system users.
- There is no `docker0` on macOS and "host" networking is the Docker Desktop VM's namespace, not macOS. Render `supervisor_network_mode = "bridge"`, omit `host_gateway_ip` (the driver resolves Docker's host-gateway, `lib.rs:960-975`), and use `host.docker.internal` for every Fort endpoint the supervisor calls: middleware `https://host.docker.internal:7444` (cert SAN `DNS:host.docker.internal`), OTLP `http://host.docker.internal:7417`, relay `host.openshell.internal:7450` with `allowed_ips` = the resolved host-gateway IP. fortd binds `127.0.0.1` and relies on Docker Desktop forwarding host-gateway traffic to macOS loopback **[live]** — M0: not run (L-A11, optional; the owner decides whether to run it or mark the macOS path unsupported in v0), see M0-report.
- Landlock/seccomp run inside the Docker Desktop Linux VM (extension-points §9). The OpenShell VM driver (libkrun) is not supported by Fort in v0.

### 3.13 Runbooks

Each runbook: symptoms → diagnosis → fix → verify. `fort doctor` first, always.

#### 3.13.1 fortd down

- *Symptoms:* agents' governed tool calls return 403 `middleware_failed` (fail closed); `fort` CLI cannot connect; Slack approvals stop; model calls keep working (no Fort code on that path); policy writes to the gateway fail — `UpdateConfig` and `CreateSandbox` of a policy that names `fort-mcp` return `INVALID_ARGUMENT` "policy middleware validation failed … ValidateConfig failed" (not `PERMISSION_DENIED`); running sandboxes stay Ready and resume governed calls once fortd is back, with no sandbox action (M0 L-A7). With the interceptor sockets down too, other interceptable writes return `PERMISSION_DENIED` "failed closed" (L-F7).
- *Diagnose:* `systemctl status fortd`; `journalctl -u fortd -n 200`; exit status 78 → configuration/schema/key problem (message names it); `doctor` D03 (schema newer than binary?), D09 (key modes), D14 (disk), D05 (port taken).
- *Fix:* correct the named cause; `systemctl reset-failed fortd && systemctl start fortd`. A schema newer than the binary means a rollback was attempted without restoring the DB: follow §3.15.3.
- *Verify:* `doctor`; the `system` stream has `daemon_start` with the downtime window (architecture §F7).

#### 3.13.2 Gateway won't start because `Describe` fails

- *Symptoms:* `openshell-gateway` exits with status 1 and restarts every 5 s; journal shows one line naming the extension, e.g. "middleware registration 'fort-mcp' could not connect to https://127.0.0.1:7444", "Describe failed for 'fort': code …" or "could not connect to extension service" (M0 L-A6). Each restart attempt's graceful stop also stops every sandbox (§3.15).
- *Diagnose in order:*
  1. fortd READY? (`systemctl is-active fortd`) — the gateway refuses to start while any registered extension is unreachable.
  2. Listener and socket present: `ss -ltn sport = :7444`; `ls -l /run/fort/icp/` (0660 fort:fort-icp; `id openshell` includes `fort-icp`).
  3. TLS: `/etc/fort/ca.pem` is the CA that signed `mcp-gate.pem`; leaf SAN contains `IP:127.0.0.1`; not expired (D10); readable by `openshell` (`/etc/fort` 0751 — preflight reports an unreadable file as "malformed", baseline B-1).
  4. Audience mismatch: fortd's manifest `expected_audience` must equal the TOML `audience` (startup refuses on mismatch, `configuration.mdx:556`).
  5. Extension-JWT verification: fortd log `extension_jwt_invalid` → `/etc/openshell/jwt/public.pem` and `kid` must match `signing.pem` (rotated one without the other?).
  6. Protocol negotiation failure → version skew; see §3.13.6.
  7. Interceptor binding mismatch under `binding_policy = "exact"` → the binary's manifest and `gateway.toml` disagree (drift D07, or a manual edit).
- *Fix:* `fort up` re-renders and repairs permissions; restart fortd then the gateway.

#### 3.13.3 Disk full

- *Symptoms:* below `disk.warn_free_bytes` `doctor` D14 warns (OPS-017); below `ledger.min_free_bytes` (1 GiB) OCSF ingest is refused and D14 fails; below `ledger.critical_free_bytes` (256 MiB) the gate denies every call with `arc_fail_ledger_disk` (LED-019, R35) before SQLite starts failing; Docker pulls fail.
- *Diagnose:* `df -h /var/lib /var/lib/docker`; `du -sh /var/lib/fort/* /var/lib/docker/* /var/log/journal`.
- *Fix (safe order):* (1) `journalctl --vacuum-size=500M`; (2) `docker image prune` — removes only images no container uses; pinned supervisor/runtime images are re-pulled by digest when needed; (3) old migration backups beyond the newest one per DB; (4) `/var/backups/fort` archives already copied off-host; (5) only then ledger retention: `fort ledger export` the range and verify it offline. Then free some working space (`fort up` writes `fortd.toml`, its backup and `install.json`) and run `sudo fort up --ledger-retention-days <n>` (≥ 30), adding `--override-check disk` while under 10 GiB is free (recorded, OPS-005). `fort up` restarts `fortd`, and the first retention run comes 10 minutes after start; it purges a checkpoint-aligned prefix and writes the signed `purge` entry (LED-002, LED-016). There is no on-demand purge command (LED-016). Never delete `ledger.db` or its `-wal`.
- *Verify:* the gate stops denying within the ledger's free-space check interval (5 s, doc 04 §4) after free space is above `ledger.critical_free_bytes`; `doctor`.

#### 3.13.4 Lost admin

- No principal with working admin credentials (OIDC admin left, bootstrap token lost/expired):
  `sudo fort admin recover` → over the admin socket (root or group `fort`, AUTH-004) creates service account `break-glass-<UTCts>`, binds `admin` globally and writes a 24 h token to the invoking user's credential file (context `local`, 0600; never printed, as AUTH-009), ledger `system` `identity_changed {change: break_glass_admin_issued, principal_id, token_id, expires_at_ms, peer_uid}`. Then bind a proper OIDC admin and revoke the break-glass token. RBAC-007 guarantees at least one global admin binding always exists, so this is about credentials, not bindings.

#### 3.13.5 Key compromise

Assume compromise if a key file was read by anyone other than its owner, or a backup containing it leaked. For every case: rotate, then review the ledger window.

| Key | Do | Then check |
|---|---|---|
| `attest.key` | `systemctl stop fortd; fort up --rotate attest` | relay `tool_call_result` entries without a matching gate `tool_call_decided` (join on the decision id: relay `decision_id` = gate `payload.decision_id` = the attestation's `did`) since the suspected time |
| `ledger.ed25519` | `fort up --rotate ledger` (new kid; old public key kept for verification) | export + verify; entries signed by the old key after the compromise time are suspect; compare with any off-host checkpoint copies (doc 12) |
| OpenShell PKI / operator cert / JWT key | `fort up --rotate openshell-pki` (restarts the gateway, which restarts every agent; sandboxes are not recreated, M0 L-A10) | OCSF `DeviceConfigStateChange` and `post_commit` ledger entries for writes not made by fortd |
| `otlp.token` | `fort up --rotate otlp` (restarts both) | OCSF entries in the window are lower-assurance (doc 12) |
| `token.pepper` | `fort up --rotate pepper` → all local tokens invalid; re-issue | API audit for token use |
| `toolsecrets.kek` | `fort up --rotate toolsecrets-kek` **and** rotate every tool credential at its source (the plaintext must be assumed exposed) | tool backends' own audit logs |
| `ca.key` (Fort CA) | new CA (`--rotate ca-leaves` is not enough): stop, move `keys/ca.key`, `/etc/fort/ca.pem` and the API and gate leaves (`tls/api.*`, `tls/mcp-gate.*`) aside, `fort up`; every CLI user runs `fort login --reset-trust` | API access logs |
| Slack tokens | revoke in Slack admin, write new files, `systemctl restart fortd` | approvals decided via Slack in the window |
| `slack-action.key` | `fort up --rotate slack-action` (cards posted before stop working; re-post pending cards) | Slack decisions in the window (`approval_decided` with `via=slack`) |
| Provider keys | rotate at the provider; `fort provider rotate <name>` (doc 08) | provider usage logs |

#### 3.13.6 OpenShell upgrade broke the middleware

- *Symptoms after an upgrade:* gateway fails to start (Describe/negotiation), or every governed call returns `middleware_failed`, or `ValidateConfig` rejects our `network_middlewares`/`config`.
- *Cause:* the middleware contract is a research preview and may change without compatibility guarantees (extension-points §2). Only pinned pairs are supported (OPS-010).
- *Fix:* `sudo fort upgrade --rollback` (restores the previous pair, configs and DB backups). Never hand-install a different OpenShell version under a given Fort version.
- *Then:* open an issue with `fort doctor --json` output; the weekly conformance job (architecture §H) should have caught it first.

#### 3.13.7 Gateway can't authenticate to fortd's interceptor (expired gateway extension token)

- *Symptoms:* the `system` stream has `runtime_write_denied` entries and one `runtime_degraded {reason: gateway_extension_auth}`; `doctor` D20 fails; agents sit in `pending/runtime_write_denied`. Every interceptor-bound write fails with `PERMISSION_DENIED` "gateway interceptor 'fort' failed closed: … extension bearer token has expired": deploys, recreates and removals (`CreateSandbox`/`DeleteSandbox`), **policy updates to running sandboxes** (`UpdateConfig` — a tightened policy does not reach them yet) and **provider registration, rotation and deletion** (a revoked credential stays usable until this clears). fortd's interceptor logs nothing: the gateway refuses to send its own expired credential and never calls it. Still working: running agents (including their model calls through credential placeholders), governed tool calls, the stop switch and `StopSandbox`. Not working: **starting a sandbox** — provider-catalogue snapshots fail, the supervisor exits before ready and the sandbox is left in `Error` (M0 L-A12); sandbox `SubmitPolicyAnalysis` calls are refused too. The same step can expire the sandboxes' own tokens (the supervisor refreshes at 80% of their life on the same timers): each supervisor then exits, its sandbox goes to `Error` with `ControlSupervisorExited`, and the gateway logs `RefreshSandboxToken ... DENIED ... reason:expired_credential`; the reconciler holds it while degraded and then stops and starts it in place, which mints a fresh token (design/06 §3.5 row 17d, SPA-640). Stopping still works: `fort agent stop` and the stop switch reach the sandbox, because Fort's interceptor does not check `StopSandbox` (R122, owner decision `1A` on #442); `StartSandbox` is refused until the credential refreshes.
- *Diagnose:* `journalctl -u openshell-gateway --since -2h | grep 'extension bearer token'` (when it started); `timedatectl`, `journalctl --since -24h | grep -E 'Time jumped|clock synchronization|System clock was stepped|Forward time jump|PM: suspend'` and the `system` stream's `clock_anomaly` entries (wall-clock steps; a host or VM pause shows as forward drift, design/03 §3.16); `systemctl show openshell-gateway -p ActiveEnterTimestamp` (gateway uptime). Seen twice in M0 and reproduced (finding 12, L-A12). Cause: the gateway mints its 1 h credential and sleeps 4/5 of the remaining lifetime on the monotonic clock before refreshing, while expiry is checked against the wall clock; when the wall clock gains more than the remaining fifth (12 min) on the monotonic clock since the last refresh — shown with a forward clock step; a guest suspend stops `CLOCK_MONOTONIC` the same way (shown, but too short to expire it), and a hypervisor pause probably does too (untested) — the credential expires before the refresh, and every interceptor-bound call fails until the delayed refresh (a +45 min step gave a 32 min outage that ended exactly at the predicted refresh). So look for forward clock steps or VM pauses totalling more than about 12 min since the gateway's last refresh (the refresh comes 48 min of running, i.e. monotonic, time after the previous one — plus any pause length in wall time).
- *Fix:* it clears by itself when the gateway's delayed refresh fires (48 min of running time after the previous refresh, plus any pause); then the reconciler stops and starts (at most 60 min after it began holding them) each sandbox a failed start left in `Error` with reason `ConfigurationPending` (design/06 §3.5 row 17b; other `Error` sandboxes follow row 18). To restore at once: `systemctl restart openshell-gateway` — this **restarts every agent** (§3.15, M0 finding 1). Restart without waiting if a credential rotation or a policy tightening must take effect now; otherwise choose a quiet moment.
- *Prevent:* do not suspend or pause the Fort VM (a GCP suspend stops the guest's monotonic clock, M0 L-A12); keep NTP slewing rather than stepping once the gateway runs: prefer chrony with `makestep` limited to the first updates after boot (systemd-timesyncd steps the clock whenever the offset is large, at any time; `doctor` D18 warns), and an authenticated source (NTS) where available, and start the gateway after the clock is synchronised (`After=time-sync.target` with the wait unit enabled, §3.7.2 and S17; owner decision 2026-10-28, M0 sign-off).
- *Verify:* `doctor` D20 not failing (it warns until the journal lines are more than 1 h old); a `runtime_recovered {reason: gateway_extension_auth, confirmed: true}` entry; the pending agents reconcile on the next resync.

#### 3.13.8 A user's group roles don't apply

- *Symptoms:* a signed-in user lacks the roles that their IdP groups should give them.
- *Diagnose:* `journalctl -u fortd | grep 'groups claim'` shows "groups claim over the cap; the token's group bindings are ignored" with `count` and `cap` (200), or "groups claim unusable" for a groups claim of the wrong type or an Entra overage marker. No group name is ever logged. `fort whoami`, run as that user, shows no groups.
- *Fix:* a user in more than 200 groups keeps only their **direct user bindings**: the token's groups are ignored (fail closed). Bind the roles to the user directly, or reduce the user's group memberships in the IdP to 200 or fewer. Keycloak 26.0.8's group-membership mapper has no group filter and sends every membership, so no mapper setting helps. Google sends no groups claim at all (M0 L-K3), so Google users always need per-user bindings, and `required_groups` can't be used with Google.
- *Verify:* the user signs in again; `fort whoami` shows the roles bound to them.

### 3.14 Logs and metrics

- Logs: both services to journald. `fortd` emits JSON lines (`ts`, `level`, `target`, `msg`, structured fields; never secrets or tool bodies, SEC-002). `fort logs` wraps `journalctl -u fortd [-u openshell-gateway] -o cat`. Retention is journald's (`SystemMaxUse` default); `up` does not change journald config.
- Metrics: `GET http://127.0.0.1:7449/metrics` (Prometheus text), unauthenticated, loopback only (R23, ARC-007; blocked off-host by the firewall, OPS-016). Gateway metrics stay on `127.0.0.1:17672`. Operators scrape both through a local agent (node exporter / Prometheus agent on the VM).
- Key metrics (names fixed here; docs 02/04/10 add their own):
  `fort_build_info{version,openshell_version}`, `fort_up`, `fort_schema_version{db}`, `fort_gate_decisions_total{verdict}`, `fort_gate_jwks_mismatch_total`, `fort_gate_jwks_check_failed_total`, `fort_gate_jwks_last_compared_timestamp_seconds`, `fort_gate_latency_seconds` (histogram), `fort_ledger_entries_total{kind}`, `fort_ledger_queue_depth`, `fort_ledger_loss_total`, `fort_approvals_pending`, `fort_relay_requests_total{status}`, `fort_relay_rejected_total{reason}`, `fort_tool_server_up{project,server}`, `fort_disk_free_bytes{path}`, `fort_cert_expiry_seconds{cert}`, `fort_runtime_reachable`, `fort_watchdog_missed_total`.

### 3.15 Upgrades, backups, restore, uninstall

**Every gateway restart restarts every agent** (M0 L-A8; accepted for v0, owner decision 2026-10-22). OpenShell's graceful shutdown stops all sandboxes and its startup starts them again: files survive, processes and in-flight calls do not. This applies to `fort upgrade` (U6/U10), `up --rotate openshell-pki`, any `gateway.toml`/env change and a plain `systemctl restart`; the CLI warns before each. **A Docker restart or upgrade is an agent restart too** (M0 finding 13, owner decision 2026-10-28, M0 sign-off): the gateway's and fortd's units have `Requires=docker.service`, so restarting Docker restarts both, and Docker stops every container anyway; `fort up` therefore holds the installed Docker packages (`apt-mark hold docker-ce containerd.io`, or Ubuntu's `docker.io containerd`, S17), and a Docker upgrade is done deliberately in a maintenance window (`apt-mark unhold`, upgrade, `hold`), like a gateway upgrade. **Trade-off:** the hold also stops security updates of Docker and containerd (and the runc they ship) until the operator applies them; `doctor` D21 warns when a held package has a pending upgrade, and security fixes to runc/containerd should be applied promptly in such a window. `install.json` records which packages `up` held, so `uninstall` releases only those. A gateway **crash** is worse: every sandbox ends in Error/StartFailed ("runtime already bound to another supervisor") until the reconciler stops and starts it (design/06 §3.5 row 17a). **Don't restart the gateway again before every agent is running** (SPA-686, OpenShell v0.1.5). Start-up starts the sandboxes one after another. A restart, or a gateway exit, while it is still starting one can leave that sandbox stuck for good: no API can stop, start or delete it (openshell-extension-points §4, next to L-A8). Nothing runs unguarded, but that agent never comes back by itself. The operator sees it stay `restarting`, then `deleting` after `ready_timeout` (5 min), with Fort retrying the delete; the gateway logs "Retaining pending driver operation during gateway recovery" for its sandbox at every start. Repairing it needs a fix outside Fort's reach (upstream report 6 drafted in `docs/spike/upstream-drafts.md`, SPA-692). Fort replacing such an agent by itself is a planned follow-up (SPA-693). All three are documented operator behaviour; the first two are reported upstream.

#### 3.15.1 Pinned pairs

Each Fort release pins exactly one OpenShell version (manifest §2.2). `fort upgrade --to X` installs Fort X and the OpenShell version X pins; no other combination is ever installed (OPS-010). Pairs table lives in the release notes and `docs/support-matrix.md`.

#### 3.15.2 `fort upgrade --to <version>`

```text
U1  fetch release X manifest + minisign signature (or --release-dir); verify with the current binary's
    [signing].minisign_pubkey; verify every artefact hash; refuse downgrades (use --rollback)
U2  doctor (must pass, except D07 drift → abort: run `fort up` first); compare release X's schema_state/
    schema_ledger with install.json and refuse unless every database to be migrated has ≥ 1.1 × its size
    + 64 MiB free (ledger.db ≈ 33 GB/year at reference load, R56)
U3  fort backup create      (full archive, §3.15.4)  + sqlite online backup of openshell.db
U4  install binaries side by side: /opt/fort/releases/X, /opt/openshell/releases/<Y> (no symlink change yet)
U5  render new gateway.toml / env / fortd.toml / units into staging; show diff; require --yes or confirm
U6  stop openshell-gateway; stop fortd (drain ≤ 5 s)
U7  swap /opt/fort/current → X; install staged configs (old ones backed up per OPS-001)
U8  start fortd (runs migrations with automatic pre-migration backups, §3.10); wait READY (300 s, extended while
    fortd is `activating` and sending EXTEND_TIMEOUT_USEC, so a long ledger backup is not a failure)
U9  if OpenShell version changes: swap /opt/openshell/current → Y
U10 start openshell-gateway; wait readyz + Runtime.info (120 s)
U11 verify: doctor (all), plus: Describe negotiated, one canary sandbox (D19), relay reachable
U12 success → install.json {current: X/Y, previous: old pair}; ledger system `upgraded {from, to}`;
    if OpenShell changed, reconciler recreates every agent sandbox (generation+1) [decision]
    failure at U8–U11 → automatic rollback (§3.15.3), exit 1 with the failing check
```

**[decision]** Recreate all agent sandboxes after an OpenShell version change: existing sandboxes keep their old supervisor image; mixed supervisor/gateway versions are not qualified. Cost: agents restart (they are long-running and must tolerate restarts anyway), and **files inside a sandbox do not survive** the recreate; the agent's records, policy and ledger streams do. The same holds when `fort up` installs a new OpenShell over an old one (M26a).

#### 3.15.3 Rollback (`fort upgrade --rollback`, also automatic)

```text
R1 stop openshell-gateway, fortd
R2 swap symlinks back to install.json.previous pair
R3 restore previous configs from /var/backups/fort/<upgrade-run>/
R4 restore databases: for each DB migrated during the upgrade, copy the pre-migration backup
   (/var/lib/fort/backups/<db>-<from_version>-<ts>.db) over the live file (live file moved to
   …/backups/<db>-rolledback-<ts>.db first; -wal/-shm removed); restore openshell.db from U3
R5 start fortd (schema now equals the old binary's), then the gateway
R6 doctor; ledger system `rolled_back {from, to, reason}`
```

Ledger entries written between U8 and R1 are lost from `ledger.db` by R4 (they live on in `ledger-rolledback-*.db` for forensics); the rollback entry records the window. This is the documented cost of no-downgrade migrations.

#### 3.15.4 Backup and restore

`fort backup create` (root; coordinated through the admin socket so fortd produces consistent snapshots):

| Included | How |
|---|---|
| `state.db`, `ledger.db` | `VACUUM INTO` by fortd (consistent, includes WAL) |
| `/var/lib/fort/keys/`, `/var/lib/fort/tls/`, `install.json` | file copy |
| `/etc/fort/` (incl. `secrets/`) | file copy |
| `/etc/openshell/` (`gateway.toml`, `tls/`, `jwt/`) | file copy |
| `/var/lib/openshell/gateway/openshell.db` | SQLite online backup API (WAL-safe; `configuration.mdx:24`) |
| `/var/lib/openshell/gateway/credentials/key-encryption-key.bin` | file copy (without it provider credentials in `openshell.db` are unreadable) |
| `MANIFEST.json` | `{created_at, host, versions, schema versions, files: [{path, sha256, mode, owner}]}` |

Output: `tar` + `zstd`, mode 0600 root, default `/var/backups/fort/fort-<host>-<UTCts>.tar.zst`. **The archive contains every key and secret**; store it encrypted off-host (e.g. a KMS-encrypted bucket). `--encrypt-to <age-recipient>` is a v0.x seam.

`fort backup verify <file>`: checks every sha256 in the manifest and runs `PRAGMA integrity_check` on the DBs inside, without touching the system.

`fort backup restore <file>` (OPS-015): verify → require same fort major.minor as the archive (else restore with the matching binary first) → stop gateway and fortd → move current files to `/var/backups/fort/pre-restore-<ts>/` → place archive files with recorded modes/owners → start fortd (migrates if the archive is older, §3.10) → start gateway → reconciler `adopt()`s labelled sandboxes and tool containers (RTM-003) → ledger `system` `restored_from_backup {archive_sha256, created_at}` → `doctor`.

Restoring an older ledger is a rollback of evidence; doc 12 covers detection limits.

The relay's clock marks, `/var/lib/fort/relay-high-water` (`attest.high_water_file`, doc 10 §3.7, TLH-006), are runtime state: a backup does not hold them and a restore never writes them, so it cannot lower them (an older value would re-open replay of attestations accepted since the backup). The live file stays as it is; a host without one starts the relay as a first start, whose start guard refuses every stamp up to the wall clock plus `max_skew_future`. Only the default path is supported: `backup create` and `restore` refuse a `fortd.toml` that moves the file, and restore checks the archive's own `fortd.toml` the same way before it places anything, so an older archive that held the marks cannot bring them back (SPA-613).

#### 3.15.5 Uninstall (OPS-014)

`fort down` (root only): stop and disable `openshell-gateway` and `fortd`; nothing deleted. `fort-firewall` keeps running and enabled (§2.1): tool containers outlive the daemons, and stopping it would delete the `inet fort` table that still restricts them.

`fort uninstall`: `down`, then stop and disable `fort-firewall`, `apt-mark unhold` the packages in `install.json` `held_packages`, disable `time_wait_unit` and remove its drop-in, delete Fort-created sandboxes (through the gateway, before stopping it) and tool containers, the `fort-tools` network, the three units, `/opt/fort`, `/opt/openshell`, `/usr/local/bin` symlinks. **Keeps** `/var/lib/fort` (DBs, keys), `/etc/fort`, `/etc/openshell`, `/var/lib/openshell`, users and groups, and prints where they are.

`fort uninstall --purge --confirm-purge=<hostname>`: additionally removes the kept paths, users and groups. Refuses unless `--confirm-purge` equals `hostname`, and unless a `backup create` or `ledger export` newer than 24 h exists (override `--no-final-backup`). Pinned images are left for `docker image prune`.

---

## 4. Failure modes

| Failure | Behaviour |
|---|---|
| Prerequisite fails | `up` exits 3 before changing anything (OPS-005) |
| Download fails / hash mismatch | exit 1, nothing installed for that artefact; temp files removed |
| Image pull fails | exit 1 at S07; re-run resumes |
| `useradd`/`nft`/`systemctl` fails | exit 1 with the command's stderr; earlier steps remain (idempotent re-run) |
| fortd not READY within 120 s (S18) | exit 1; print last 50 journal lines + runbook §3.13.1. If S13 replaced `fortd.toml`: the refused file is kept as `/etc/fort/fortd.toml.rejected` (0600; an earlier one is backed up first), the previous file is restored from this run's backup and fortd restarted on it once; the output says the new settings were not applied (both journals if the previous file fails too). Of the files this run wrote, only `fortd.toml` is put back (SPA-488); `install.json`'s settings for it go back too, before the restart (SPA-525): `api_addr` and the `oidc`, `slack`, `step_up`, `ledger_retention_days` and `console` inputs, only while the file still holds what S04 wrote; a setting the record still holds that the restored file does not is named by its flag. A refused first step-up secret file is then removed by the next plain run, and a refused `--no-step-up-client-secret` makes it refuse at S02 |
| Gateway not ready (S19) | exit 1; print both journals + runbook §3.13.2 |
| Catalogue check fails (S20) | exit 1 (the gateway does not see Fort's provider profiles: interceptor registration or `provider_profile_sources` wrong); gateway and fortd keep running; re-run `up` |
| Power loss mid-`up` | atomic file writes; partial steps redone on next run; keys either fully written (fsync+rename) or absent |
| Migration backup lacks space | fortd exit 78 (OPS-009) |
| Migration fails | transaction rolled back; fortd exit 78; DB unchanged since the pre-migration backup; `doctor` D03 |
| Upgrade verification fails | automatic rollback (§3.15.3) |
| Rollback itself fails | stop both services (fail closed: governed calls already denied while fortd is down), print manual restore steps with exact file paths, exit 1 |
| Config drift detected at runtime | fortd checks rendered-file hashes at start and every 60 s; mismatch → `system` ledger `config_drift {path, expected, actual}` (once per differing hash; a file that matches again re-arms it), health `degraded`, metric; a missing or unreadable file is drift; it does not rewrite files. fortd skips the two root-only files (`gateway.toml`, `openshell-gateway.env`); `doctor` D07 and `fort up` check them (OPS-007, M15d Q7). A tick while `fort up` runs (files rendered at S13–S17, the record saved at S24) can record one `config_drift` for a file it just rewrote; the next tick after S24 clears it |
| docker0 IP changes | doc 10 §4; `doctor` D11; `fort up` re-renders `gateway.toml` (restarts gateway) and fortd recompiles all agents (generation+1) |
| Disk below `ledger.critical_free_bytes` (256 MiB) | gate denies `arc_fail_ledger_disk` (LED-019); below `disk.warn_free_bytes` doctor warns (OPS-017) |
| Clock not synced | warn; OIDC step-ups may fail `auth_time` checks |
| Gateway's own extension credential expired (M0 finding 12) | every interceptor-bound write fails closed (`PERMISSION_DENIED` "… extension bearer token has expired"): creates, removals, `UpdateConfig` and provider writes are delayed, catalogue snapshots fail and `StartSandbox` fails (sandbox left in `Error`); stops and governed calls keep working; fortd degraded `gateway_extension_auth` (design/06 §3.16), `doctor` D20 fails; runbook §3.13.7 |

---

## 5. Configuration

`fort up` flags (§2.1) with defaults: `--api-addr` = default-route interface IPv4; `--firewall nftables`; tools subnet `172.30.0.0/24` (auto-shifted to the next free /24 in 172.30.0.0/15 if taken). All rendered keys are listed in §3.8 with their values. Ports (fixed in v0; changing any is a code change because architecture §A and the compiled policies assume them): 7443, 7444, 7417, 7450, 17670, 17671, 17672.

This doc owns the `[disk]` section of `fortd.toml`:

| Key | Type | Default | Validation |
|---|---|---|---|
| `disk.warn_free_bytes` | u64 | 5368709120 | > `ledger.min_free_bytes` (doc 04) |
| `disk.check_interval_secs` | u32 | 10 | 1..300 |
| `store.backups_keep` | u32 | 5 | 1..50 |
| `store.backups_dir` | path | `/var/lib/fort/backups` | absolute, on the same filesystem as the DBs |

---

## 6. Storage

No new tables. Files: `install.json` (§2.3); migration backups `/var/lib/fort/backups/<db>-<schema_version>-<UTCts>.db` (newest 5 per DB); `up` file backups `/var/backups/fort/<run-ts>/…`; archives `/var/backups/fort/*.tar.zst`. Migrations themselves are owned by `fort-store` (`migrations/state/`, `migrations/ledger/`).

Ledger `system` entry kinds written here (payloads in the design/04 §2.3 catalogue, R59): `install_override`, `schema_migrated`, `config_drift`, `upgraded`, `rolled_back`, `restored_from_backup`, `disk_low` / `disk_ok`, `probe_run` (design/16); the bootstrap and break-glass admins are `identity_changed` with `change: bootstrap_admin_created` / `break_glass_admin_issued`.

---

## 7. Test vectors and acceptance tests

E2E on a fresh Ubuntu 24.04 VM (x86_64 and arm64 runners), Docker 28, network egress firewalled to the allowlist (ARC-006):

| Test | Steps → expected | Contracts |
|---|---|---|
| `ops_001_up_twice` | `up` → `up` again: second run reports every step `skip`, no file mtime changes, no service restarts; then edit `gateway.toml`, `up` → file restored and old one present under `/var/backups/fort/<ts>/etc/openshell/gateway.toml` | OPS-001 |
| `ops_002_telemetry_off` | gateway `/proc/<pid>/environ` has `OPENSHELL_TELEMETRY_ENABLED=false`; egress firewall log shows no connection to `events.telemetry.data.nvidia.com` over a 10-min run **that drives sandbox, provider and policy lifecycle RPCs** (telemetry is event-driven, not periodic, so an idle window proves nothing; M0 L-A4) | OPS-002, ARC-006 |
| `ops_003_ready_order` | `systemd-analyze` / journal timestamps: `READY=1` after `:7444`, `:7417` and icp sockets are bound; gateway `ExecStart` after READY | OPS-003 |
| `ops_003_shutdown_fits_timeout` | render with `daemon.shutdown_timeout` 25 s → unit has `TimeoutStopSec=30`; set 40 s → `TimeoutStopSec=45`; a hand-edited unit with a smaller value → `doctor` D07 config drift and `fort-config` refuses to start (exit 78) | OPS-003 |
| `ops_004_migrate_from_n_minus_1` | install release N−1 fixture, create data, `upgrade --to N` → migrations applied, backup file `state-<v>-<ts>.db` exists and opens, data intact | OPS-004, OPS-009 |
| `ops_004_newer_schema_refuses` | put a DB with schema N+1 → fortd exits 78, not restarted, `doctor` D03 fail | OPS-004, OPS-018 |
| `ops_005_prereq_block` | fake kernel without Landlock (container test harness) → `up` exit 3, no changes; with `--override-check landlock` → proceeds, `install.json.overrides` has it | OPS-005 |
| `ops_006_hash_mismatch` | serve a tarball with one byte changed → exit 1, nothing in `/opt/openshell/releases` | OPS-006 |
| `ops_007_drift` | append a comment to `fortd.toml` → within 60 s a `config_drift` system entry; `doctor` D07 fail (an edit to the root-only `gateway.toml` → `doctor` D07 fail) | OPS-007 |
| `ops_008_one_operator_cert` | no file on disk contains a private key whose public key matches `/etc/openshell/tls/ca.pem`; only one cert with `OU=operator` exists | OPS-008 |
| `ops_009_backup_retention` | 7 upgrades in a row (fixture migrations) → exactly 5 backups per DB remain | OPS-009 |
| `ops_010_failed_upgrade_rolls_back` | upgrade to a fixture release whose gateway fails Describe → automatic rollback; versions, configs and DBs equal the pre-upgrade state (hash compare); `rolled_back` entry | OPS-010 |
| `ops_011_doctor` | healthy install → exit 0 and schema versions printed; stop gateway → exit 1 | OPS-011 |
| `ops_012_watchdog` | hold an external `BEGIN EXCLUSIVE` on `state.db`, so fortd's 1 s write probe misses → systemd restarts fortd within 45 s; release it → keep-alives resume (the ledger writer's own stall is M08i3's `ops_012_watchdog_stall`) | OPS-012 |
| `ops_013_bootstrap_once` | `admin bootstrap` twice → one token, second run "admin exists"; token only in the invoking user's 0600 credential file, absent from stdout/journal; DB contains only the argon2 hash | OPS-013, AUTH-002, AUTH-009 |
| `ops_014_uninstall_keeps` | `uninstall` → DBs and keys still present, units gone; `--purge` without confirm → refused | OPS-014 |
| `ops_015_backup_restore` | create → corrupt one file in a copy → `verify` fails; restore the good archive on a fresh VM after `up` → agents adopted, ledger verifies, `restored_from_backup` entry | OPS-015 |
| `ops_016_firewall` | from another container on the default bridge: connect `172.17.0.1:7450` and `:7449` → dropped; from a tool container: connect to every host listener port (7443, 7444, 7417, 7449, 7450, 17670–17672, 22) on the docker0 and `arc-tools0` addresses → dropped, `169.254.169.254` → dropped; as uid `fort`: connect to a tool container → succeeds (replies not dropped, M0 L-J2); as a non-fort local user: connect to a tool container → dropped | OPS-016 |
| `ops_017_disk_low` | fill the filesystem below 5 GiB → doctor D14 warns and `fort_disk_free_bytes` reports it; below 256 MiB → gate returns `arc_fail_ledger_disk` within 10 s; free space → allows again | OPS-017, LED-019 |
| listeners snapshot | `ss -ltnp` equals the expected table | ARC-007 |
| file audit | every path in §3.3 has the listed owner/mode | SEC-001, SEC-005 |

---

## 8. Contracts

Implements: **OPS-001**, **OPS-002**, **OPS-003**, **OPS-004**; contributes to **ARC-006**, **ARC-007**, **AUTH-002**, **AUTH-004**, **SEC-001**, **RBAC-007**.

OPS-004 as amended by R26 and M0 finding 14: **OPS-004** — `fortd` applies pending migrations at startup before binding any listener, after writing a consistent backup of each affected database with `VACUUM INTO` and checking it — `PRAGMA integrity_check` for `state.db`; for `ledger.db` `PRAGMA quick_check` plus a re-verification of the backup's hash chains and checkpoints (the `fort ledger verify` algorithm); while backups and migrations run it extends its systemd start timeout (`EXTEND_TIMEOUT_USEC`); a schema newer than the binary refuses to start. *Why:* a plain file copy of a WAL database is not consistent. *Test:* e2e upgrade from release N-1 fixture.

Proposed new IDs (next free in OPS; adopted in CONTRACTS.md):

- **OPS-005** — `fort up` changes nothing when any prerequisite check fails, unless that check is overridden by id; every override is recorded in `install.json` and the `system` ledger stream. *Test:* e2e prereq harness.
- **OPS-006** — OpenShell artefacts (gateway binary, supervisor, sandbox runtime and default images) are installed only if their SHA-256 or digest matches the release manifest compiled into the `fort` binary, and `gateway.toml` references every image by digest. *Test:* tampered artefact e2e + render snapshot.
- **OPS-007** — `fortd` detects any change to the files `fort up` renders (hash compared with `install.json`) at start and every 60 s, records a `config_drift` system ledger entry and reports degraded health; `doctor` fails until `fort up` is re-run. fortd watches the rendered files user `fort` can read; the two root-only ones, `/etc/openshell/gateway.toml` and `/etc/fort/openshell-gateway.env`, are checked by `doctor` D07 as root and by every `fort up` run (M15d Q7). *Test:* e2e drift.
- **OPS-008** — Exactly one certificate with `OU=operator` chains to the gateway's client CA, and the private key of that CA is never written to disk. *Test:* e2e file scan.
- **OPS-009** — The pre-migration backups of OPS-004 are written to `/var/lib/fort/backups/<db>-<schema_version>-<UTCts>.db`, the newest 5 per database are kept, and `fortd` refuses to start (exit 78) if a backup cannot be written. *Test:* e2e upgrade chain + disk-full harness.
- **OPS-010** — Only release-manifest pinned Fort/OpenShell pairs are installed; `fort upgrade` takes a full backup first and, if post-upgrade verification fails, restores binaries, rendered configs and databases to their pre-upgrade state automatically. *Test:* failed-upgrade e2e.
- **OPS-011** — `fort doctor` exits non-zero when any check fails and always prints the applied and supported schema versions of `state.db` and `ledger.db`. *Test:* e2e.
- **OPS-012** — `fortd` sends systemd watchdog keep-alives only while the gate executor, ledger writer, OTLP receiver, interceptor server and approval expiry loops have all made progress within the last 15 s. *Test:* stall injection.
- **OPS-013** — A bootstrap admin token is issued only when no principal holds `admin` globally; it is delivered only through the invoking user's credential file (AUTH-009) and only its hash is stored. *Test:* e2e.
- **OPS-014** — Uninstall without `--purge` never deletes `state.db`, `ledger.db` or key material; `--purge` requires `--confirm-purge=<hostname>`. *Test:* e2e.
- **OPS-015** — Backup archives carry a SHA-256 manifest; restore verifies every file before replacing anything and records a `restored_from_backup` system ledger entry. *Test:* e2e.
- **OPS-016** — With the default firewall, Fort's internal ports (7444, 7417, 7449, 7450, 17670–17672) accept connections only via loopback, tool containers cannot reach host services or `169.254.0.0/16`, and only uid `fort` can open connections into the tools subnet. *Test:* e2e probes.
- **OPS-017** — Below `disk.warn_free_bytes` free space on the state filesystem, `fort doctor` warns and the `fort_disk_free_bytes` metric reports it; the gate's disk-low denial is LED-019. *Test:* e2e fill.
- **OPS-018** — `fortd` exits with code 78 on invalid configuration, a schema newer than the binary, or unusable key files, and systemd does not restart it for that code. *Test:* e2e.

---

## 9. Open items

- **[decision]** Release tarballs over `.deb`/`install.sh` (§3.4) — recommended.
- **[decision]** Ephemeral OpenShell client CA (§3.5) — recommended.
- **[decision]** Recreate agent sandboxes after an OpenShell version change (§3.15.2) — recommended.
- **[decision]** Release signing with minisign keys embedded in the binary (§2.2) — recommended (cosign keyless is the alternative; heavier dependency).
- Resolved in M0 (L-A1) for v0.1.5 and re-done in M26a for v0.1.9: image digests and gateway tarball hashes are in §2.2 (arm64; x86_64 pulls re-verified in phase 2, `spike/evidence/L-A1/phase2-x86_64/`). `[profiles]`, `[fort.images]` and `[signing]` are filled at release.
- Resolved in M0 (L-H1): `OTEL_EXPORTER_OTLP_LOGS_HEADERS` is percent-decoded and the bearer reaches the gateway and every supervisor (arm64; supervisors confirmed on x86_64 in phase 2).
- Resolved in M0 (L-A2): the gateway runs under `ProtectSystem=full` as non-root `openshell` in group `docker` with the §3.7.2 unit unchanged, given the §3.3 directory modes 0751 for `/etc/fort` and `/etc/openshell` (baseline B-1/B-2) (arm64; x86_64 confirmed in phase 2).
- Resolved in M0 (L-A5): the workload qualifies under Docker's default AppArmor profile; `"Unconfined"` is not needed (arm64; x86_64 confirmed in phase 2).
- Resolved in M0 (L-A7, L-A8): policy writes fail while fortd is down (ValidateConfig → INVALID_ARGUMENT); sandboxes do **not** survive a gateway restart unchanged — they are restarted (graceful) or left StartFailed (crash), see §3.15.
- Resolved in M0 (L-J1, L-J2, L-D2): the nftables table coexists with Docker's rules; the input chain needs `ct state established,related accept` first (§3.9); connections from the host netns to the docker0 address arrive on `lo` but with the host's primary address as source (Docker MASQUERADE) (arm64; x86_64 and GCP metadata confirmed in phase 2).
- Resolved in M0 (L-A10): after `--rotate openshell-pki` the gateway restart restarts every sandbox with the new guest CA; no recreation needed (§3.5).
- Resolved in M0 (L-A3): `[openshell.gateway.credential_storage] key_encryption_key_path` is accepted; the gateway creates the KEK there (`crates/openshell-driver-db-credstore/src/lib.rs:116-120`).
- macOS path (§3.12): not supported in v0 (owner decision 2026-10-28, M0 sign-off; L-A11 not run).

---

## 10. Issues for the lead

All resolved in the consolidation round ([RESOLUTIONS.md](RESOLUTIONS.md)):

1. Two interceptor registrations — resolved by R1/R39 (§3.8.1).
2. Socket path and group — resolved by R1: `/run/fort/icp/{validate,audit}.sock`, group `fort-icp`.
3. SEC-001 wording — resolved by R25: SEC-001 amended, per-file owners in SEC-005 (doc 12 §6, this doc §3.3).
4. CA certificate location — resolved in architecture §G (R25): CA certificate `/etc/fort/ca.pem`, CA key in `keys/`.
5. Consistent migration backups — resolved by R26 (`VACUUM INTO` + check; OPS-004, engineering-standards §3); the ledger check changed with M0 finding 14.
6. Daemon config schema — resolved by R37: each section's key names are owned by the doc that owns the section (doc 06 §5); §3.8.3 uses them.
7. Gateway OIDC not configured — resolved by R2: gateway attribution is fortd's operator identity only; human attribution lives in the ledger.
8. Disk-low step in the gate — resolved by R35: no new gate step; LED-019 (`arc_fail_ledger_disk`) is the only disk rule on the decision path; OPS-017 is the warning.
9. `/metrics` on `:7443` — resolved by R23: `127.0.0.1:7449`, unauthenticated, loopback only.
