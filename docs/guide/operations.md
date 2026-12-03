# Operations

This is the runbook for a running Fort: how to check its health, what each warning means and what to do when something breaks. It assumes you installed with [Install Fort on one VM](install.md).

**Start every investigation the same way.** Run `sudo fort doctor` first. It checks the whole installation in a few seconds and most rows tell you the fix.

## What runs where

| Piece | What it is | Look at it with |
|---|---|---|
| `fortd` | The Fort daemon: the API, the policy decisions, the approvals and the ledger. Runs as user `fort`. | `systemctl status fortd`, `journalctl -u fortd` |
| `openshell-gateway` | The OpenShell gateway: it starts and isolates the agents' sandboxes. Runs as user `openshell`. | `systemctl status openshell-gateway`, `journalctl -u openshell-gateway` |
| `fort-firewall` | Fort's own firewall table, `inet fort`. | `sudo nft list table inet fort` |

Fort's ports: 7443 (API, on the address you chose at install), and on `127.0.0.1` only: 7444, 7417, 7449 (metrics), 17670 to 17672, and 7451 (the console, when it is on; its address can be changed at install). Port 7450 is on the Docker bridge address (`docker0`). Nothing listens on every address.

If `fortd` is down, Fort fails closed: governed tool calls are denied. Model calls keep working, because no Fort code sits on that path.

## Reading `fort doctor`

```bash
sudo fort doctor
```

Run it as root for all checks. Without root, the rows marked (r) below are skipped. Add `--json` for scripts. The command exits 0 when no row is `FAIL`, and 1 otherwise. A row that cannot run counts as `FAIL`, never as `ok`.

Each row is `ok`, `WARN`, `FAIL`, `info` or `skip`. The detail ends with the fix in parentheses. The last lines always show the database versions, for example `state.db 7/7, ledger.db 3/3 (applied/supported)` (applied over supported), even when a check fails.

| Id | What it checks | FAIL or WARN when |
|---|---|---|
| D01 | The install prerequisites again ([install](install.md#2-run-fort-up)). | Any prerequisite fails. |
| D02 | The running programs match the recorded pair of Fort and OpenShell versions, and that pair is one Fort supports. | They differ. |
| D03 | Database versions, pending migrations, the newest pre-migration backup. | A database is newer than the program (FAIL), no backup exists (WARN), or there is not room for a pending migration's backup (FAIL). |
| D04 | The three services are active; restarts in the last hour (r). | A unit is inactive (FAIL), or restarted more than 3 times (WARN). |
| D05 | Listeners: exactly the ports above (the console's too, when it is on), nothing on every address. | Anything else listens, or something is missing. |
| D06 | The gateway answers `readyz`, and has loaded Fort's extensions. | It does not. |
| D07 | Config drift: every file `fort up` wrote still matches its recorded hash. | A file changed or is gone. See [Drift](#drift). |
| D08 | The gateway's telemetry setting is off (r). | It is not. |
| D09 | Key and secret files have the right owner and mode (r). | They do not. |
| D10 | Certificate expiry. API and tool-gateway certificates renew by themselves. | Under 14 days (FAIL) or 30 days (WARN); for the OpenShell certificates, under 30 (FAIL) or 90 (WARN). |
| D11 | The Docker bridge address equals the recorded one. | It changed. Run `sudo fort up`. |
| D12 | Every desired tool server is healthy. | A tool server is crash-looping or failed (FAIL), or unhealthy (WARN). |
| D13 | The firewall table is loaded and equals its file (r). | It is missing or differs. |
| D14 | Free disk space on `/var/lib` and Docker's data, ledger size. | Under 1 GiB (FAIL) or under 5 GiB (WARN). See [Disk full](#disk-full). |
| D15 | No ledger rollback is suspected; the ledger's latest checkpoint is fresh; the last 1,000 `system` entries verify; no `loss` entries in 24 hours. | A rollback is suspected ([Runbook](#the-ledger-may-have-been-rolled-back)) or the flag can't be read (FAIL), verification fails (FAIL), or entries were lost (WARN). |
| D16 | Active stop switches. | Never fails; it only reports. |
| D17 | At least one admin; bootstrap token age; OIDC reachable if configured; the authorisation set is current; Slack. | No admin (FAIL), `fortd`'s last authorisation rebuild failed (FAIL: read `fortd`'s log for "authorisation", then restart `fortd` or make any role or binding change), bootstrap token older than 30 days (WARN). While Slack is on it always warns, because `fortd` doesn't report Slack's connection yet: check `sudo journalctl -u fortd`. |
| D18 | Clock sync; warns when the NTP client is systemd-timesyncd, which steps the clock. | Not synchronised, or timesyncd (WARN). |
| D19 | `--deep`: starts a canary sandbox. | Not available in this release. |
| D20 | The gateway can authenticate to `fortd` ([Runbook](#the-gateway-cannot-authenticate-to-fortd)), and the gateway signs tool-call tokens with the key Fort holds ([Runbook](#the-gateway-signs-with-a-key-fort-does-not-hold)). | Degraded, a key mismatch, or a key check that has stopped running (FAIL); recent journal lines, or a fresh start that has not compared the keys yet (WARN). |
| D21 | Held Docker packages with a pending update. | An update is waiting (WARN). |
| D22 | The console, when it is on ([Console](console.md)). | It is on and not serving correctly. |

`sudo fort doctor --probe` runs these checks and then the escape test: a set of attempts to break out of a sandbox, with a PASS, FAIL or INCONCLUSIVE result. Run it after you install and after any change to the host's network, Docker or OpenShell. It is described in [Trust you can check](trust.md#run-the-escape-test).

## Logs and metrics

Both services log to the system journal. `fortd` writes JSON lines and never writes secrets or tool arguments to its log.

```bash
sudo journalctl -u fortd --since -1h -o cat
sudo journalctl -u openshell-gateway --since -1h -o cat
```

Metrics are Prometheus text on `http://127.0.0.1:7449/metrics`, with no login, reachable from the VM only. The gateway's own metrics are on `127.0.0.1:17672`. Scrape both with an agent on the VM.

In this release the daemon emits these series:

| Metric | What it tells you |
|---|---|
| `fort_build_info` | The Fort version that is running. |
| `fort_start_time_seconds` | When the daemon started; a jump means it restarted. |
| `fort_api_requests_total`, `fort_api_request_duration_seconds` | API traffic and latency, by method and result. |
| `fort_api_streams_active` | Open watch streams. |
| `fort_authz_denied_total` | Calls refused for missing permission. |
| `fort_gate_jwks_mismatch_total`, `fort_gate_jwks_check_failed_total`, `fort_gate_jwks_last_compared_timestamp_seconds` | The gate's check that the gateway signs with the key Fort holds: mismatches, comparisons that couldn't reach the gateway, and the time of the last comparison. D20 reads them. |
| `fort_disk_free_bytes{volume="...",path="..."}` | Free bytes on the volume holding `state.db` and on the one holding `ledger.db`, read by `fortd`. A failed read keeps the last good value, and a volume has no series until its first good read. |
| `fort_degraded{reason="..."}` | 1 while Fort is degraded for that reason, else 0. This release reports `config_drift` (see [Drift](#drift)), `gateway_extension_auth` (the gateway cannot authenticate to `fortd`), `gate_jwks_mismatch` and `authz_rebuild` (the last authorisation rebuild failed: the previous set stays active and credential handouts are refused). |

Alert on `fort_degraded`, and on the checks that exist today: `sudo fort doctor` (exit code), `fort status` and the journal. Series for the ledger queue, certificate expiry, pending approvals and tool-server health are not emitted yet. While the console is on, the page also carries its series: `fort_console_sessions`, `fort_console_logins_total{result}`, `fort_console_rejected_total{reason}` and `fort_console_ledger_failures_total`.

## Drift

Two different things are called drift.

**Config drift: a Fort file changed on the host.** `fort up` records a hash of every file it writes (`/etc/fort/fortd.toml`, `/etc/openshell/gateway.toml`, the unit files and others). `fortd` compares them at start and every minute, and `sudo fort doctor` (D07) compares them all.

- A changed or missing file is drift. `fortd` writes one `config_drift` entry to the `system` stream for each changed hash and shows `fort_degraded{reason="config_drift"}`. It never rewrites a file itself.
- Fix: put the file back, or run `sudo fort up`, which writes every file again and keeps the old one under `/var/backups/fort/<time>/`. Restart the service whose file changed.
- To see what happened: `fort ledger query --stream system --kind config_drift`.

`fort up` has a flag for the settings an operator is expected to change: the console (`--console`, `--console-*`), Slack, the OIDC issuer, the step-up client (`--step-up-client-id`, `--step-up-client-secret-file`) and the ledger retention (`--ledger-retention-days`). It records them in `install.json` and keeps them on every later run, and D07 stays quiet, because the file is rendered, not hand-edited.

Most of `fortd.toml` has no flag, for example the console's `session_idle` and `session_max`. Editing one of those by hand shows as drift until the next `fort up`, which then writes the file again without your edit.

**Runtime drift: a running agent no longer matches its policy.** Every minute, Fort compares each running sandbox with what the policy says it should be: the network policy, the providers, the image. A difference is written to the agent's ledger stream as `drift_detected`, then corrected (`drift_corrected`), by updating the policy or recreating the sandbox. If any sandbox shows a global OpenShell policy that Fort did not write, Fort stops every agent and starts none until it clears; that means someone bypassed Fort and you should look into it. A sandbox that is running while it should be stopped is stopped again.

## Degraded states

The daemon reports a degraded state in `fort status` and `fort doctor`; the two below come from the gateway and from the files on the host. The `fort_degraded` metric also carries `gate_jwks_mismatch` and `authz_rebuild` ([Logs and metrics](#logs-and-metrics)).

| Reason | Meaning | Where to go |
|---|---|---|
| `config_drift` | A Fort file on the host differs from what `fort up` wrote. | [Drift](#drift) |
| `gateway_extension_auth` | The gateway cannot authenticate to `fortd`; writes are delayed. | [Runbook](#the-gateway-cannot-authenticate-to-fortd) |

Agents have their own states. `fort agent list` shows them. Two need you: **`crashed`** (it restarted ten times in a row, or its sandbox was lost five times in an hour) and **`failed`** (it exited with an error and its restart rule says do not restart). Look at the agent's ledger stream, fix the cause, then `fort agent restart <project>/<agent>`, or apply the policy again.

**A gateway restart restarts every agent.** OpenShell stops all sandboxes when the gateway stops and starts them again when it comes back. Files survive; running processes and calls in flight do not. After the gateway is back, Fort stops and starts each sandbox once more, and records that in the agent's stream as `sandbox_restart_after_gateway`. The same happens when you restart Docker. Do these in a quiet moment.

## Runbooks

Each runbook is: what you see, how to find the cause, the fix, how to check.

### `fortd` is down

*You see:* governed tool calls fail (Fort fails closed): the agent sees a connection reset, not a 403, and no call reaches the tool server; `fort` cannot connect; approvals stop. Model calls keep working. New policy cannot be applied. Running agents resume governed calls by themselves when `fortd` is back.

*After every restart,* for about 5 seconds, agents' tool calls are refused with a 401 `relay_attest_stale` (the ledger records `relay_rejected` with reason `attest_stale`). That is the relay's start guard (TLH-006), by design: the relay will not accept a call that was attested before this start. The agent should retry; nothing is wrong.

*What a start does:* a `fortd` start does not recreate running agents. It adopts the sandboxes and tool containers that are already there, checks them for [drift](#drift) and corrects what differs. It also removes anything an interrupted [escape test](trust.md#run-the-escape-test) left behind. `fortd` reports itself ready once this is under way, at most a minute after it starts; if the gateway is not up yet, it reports ready at once and the checks follow when the gateway is.

*Restarts:* systemd restarts `fortd` when it dies (`Restart=always`), and also when it is alive but stuck. `fortd` tells systemd it is healthy every 15 seconds, and only while its gate, ledger writer, OTLP receiver, interceptor, approval-expiry timer, `state.db` writes and reconciler are all making progress. After 30 seconds without a signal, systemd restarts it. A long database upgrade is not killed while it keeps reporting progress.

*Find the cause:*

```bash
sudo systemctl status fortd
sudo journalctl -u fortd -n 200 -o cat
sudo fort doctor
```

Exit status 78 means a configuration, database or key problem; the message names it. If this follows a `sudo fort up` that changed `fortd.toml`, look for `/etc/fort/fortd.toml.rejected`: `fort up` keeps the file `fortd` refused there and restarts `fortd` on the previous one. Doctor rows to read: D03 (database newer than the program), D09 (key modes), D14 (disk), D05 (a port is taken).

*Fix:* correct the named cause, then `sudo systemctl reset-failed fortd && sudo systemctl start fortd`.

*Check:* `sudo fort doctor`, and the `system` stream has a `daemon_start` entry that records how long it was down.

### The gateway will not start

*You see:* `openshell-gateway` exits and restarts every 5 seconds. The journal names an extension, for example "middleware registration 'fort-mcp' could not connect", or "Describe failed". Each attempt also stops every sandbox.

*Find the cause, in this order:*

1. Is `fortd` ready? `systemctl is-active fortd`. The gateway refuses to start while `fortd` is unreachable.
2. Is the port open and the socket there? `ss -ltn sport = :7444` and `ls -l /run/fort/icp/`. The sockets belong to group `fort-icp`, and user `openshell` must be in it (`id openshell`).
3. TLS: `/etc/fort/ca.pem` signed the gateway-facing certificate, the certificate has not expired (D10), and `openshell` can read `/etc/fort` (an unreadable file is reported as "malformed").
4. `fortd` logs `extension_jwt_invalid`: the gateway's public key (`/etc/openshell/jwt/public.pem`) and its `kid` do not match its signing key.
5. A file was edited by hand: D07 shows drift.

*Fix:* `sudo fort up` writes the files again and repairs permissions. Then restart `fortd`, then the gateway.

### Disk full

*You see:* D14 warns under 5 GiB. Under 1 GiB the ledger refuses to take OpenShell's events and D14 fails. Under 256 MiB the gate denies every call with `arc_fail_ledger_disk`, before the database can fail. Docker pulls fail.

*Find the cause:* `df -h /var/lib /var/lib/docker`, then `sudo du -sh /var/lib/fort/* /var/lib/docker/* /var/log/journal`.

*Fix, safest first:*

1. `sudo journalctl --vacuum-size=500M`.
2. `docker image prune`: removes only images no container uses. Pinned images are pulled again when needed.
3. Old migration backups beyond the newest one for each database, in `/var/lib/fort/backups`.
4. Archives in `/var/backups/fort` that you have already copied off the VM.
5. Only then, ledger retention. Export the range (`fort ledger export --out <dir>`) and verify the export offline ([The ledger](ledger.md)). Then free some working space (`fort up` writes `fortd.toml`, its backup and `install.json`) and set the retention with `fort up`, adding `--override-check disk` while less than 10 GiB is free (the override is recorded):

   ```bash
   sudo fort up --ledger-retention-days 90 --override-check disk
   ```

   `--ledger-retention-days` takes 0 (keep everything, the default) or 30 to 36500. `fort up` restarts `fortd`, and the first retention run comes 10 minutes after it starts. It removes a checkpoint-aligned prefix and signs a `purge` entry. There is no command to purge on demand. Never delete `ledger.db` or its `-wal` file.

*Check:* the gate stops denying within seconds of free space rising above 256 MiB; then `sudo fort doctor`.

### Lost admin

*You see:* nobody can sign in with a role that can administer Fort: the admin left, or the bootstrap token expired.

If the `bootstrap-admin` service account still exists, issue it a new 24-hour token and use it with `--context local`:

```bash
sudo fort up --reissue-bootstrap-token
fort --context local whoami
```

Then bind a proper admin ([Roles and access](rbac.md)). Keep `bootstrap-admin` until a second admin has signed in at least once.

On an install with [local accounts](local-accounts.md) there is no bootstrap account: a local administrator who lost their password gets a new temporary one from root with `sudo fort admin local reset <principal-id>`, and root can add another administrator with `sudo fort admin local create <name> --person <email> --role admin`.

If that does not work, or nobody can sign in, use the local socket on the VM as root or a member of the `fort` group: `sudo fort --socket role bindings` works without signing in, and the same flag binds a new admin ([If you are locked out](rbac.md#if-you-are-locked-out)). It is recorded in the ledger as a break-glass session.

### Key compromise

Assume compromise if a key file was read by anyone but its owner, or an archive holding it leaked. In every case, rotate the key, then look through the ledger for the window since the suspected time. `fort up --rotate` asks before it restarts services; add `--yes` without a terminal.

| Key | Do | Then check |
|---|---|---|
| Tool-call attestation key | `sudo fort up --rotate attest` | Tool results with no matching gate decision since the suspected time. |
| Ledger signing key | `sudo fort up --rotate ledger` (the old public key is kept so old entries still verify) | `fort ledger export` and `fort ledger verify`; entries signed after the compromise are suspect. Compare with any off-host copy of a checkpoint. |
| OpenShell certificates and gateway token key | `sudo fort up --rotate openshell-pki` (restarts the gateway, so every agent restarts) | OpenShell events and `post_commit` entries for writes `fortd` did not make. |
| OTLP bearer | `sudo fort up --rotate otlp` (restarts both services) | OpenShell events in the window are lower-assurance. |
| Token pepper | `sudo fort up --rotate pepper` (every local token stops working; sign in again, reissue the bootstrap token) | API access logs. |
| Tool-secret key | `sudo fort up --rotate toolsecrets-kek`, **and** rotate every tool credential at its source | The tool backends' own audit logs. |
| Slack action key | `sudo fort up --rotate slack-action` (Slack cards posted earlier stop working) | Decisions made through Slack in the window. |
| API and service certificates | `sudo fort up --rotate ca-leaves` | The CA itself is unchanged. |
| Provider keys | Rotate at the provider, then `fort provider rotate <name> --project <project> --api-key-file <key-file>` | The provider's own usage logs. |

### The gateway cannot authenticate to `fortd`

The gateway holds a one-hour credential for calling `fortd`. It refreshes it on a timer that does not count suspended time, while the credential's expiry uses the wall clock. If the wall clock jumps forward by more than about 12 minutes since the last refresh (a clock step, or a VM that was paused or suspended), the credential expires before it is refreshed and everything that writes through `fortd` fails until the refresh. This was seen twice during development.

*You see:*

- `sudo fort doctor` fails D20.
- The `system` stream has `runtime_write_denied` entries and one `runtime_degraded` entry with reason `gateway_extension_auth`; agents wait in `pending`.
- Deploys, recreates, removals, **policy updates to running agents** (a tightened policy does not reach them) and provider registration, rotation and deletion fail with "gateway interceptor 'fort' failed closed: ... extension bearer token has expired". A revoked provider credential stays usable until this clears.
- **Starting** a sandbox fails and leaves it in `Error`.
- Still working: running agents (including their model calls), governed tool calls, the stop switch and stopping an agent.
- A jump of more than about 12 minutes can also expire the agents' own credentials. Each such agent stops with `ControlSupervisorExited` (the gateway logs `expired_credential`). Fort restarts each one in place, keeping its files, once the gateway can authenticate again. The agent's ledger stream records each as `sandbox_restart_after_gateway` with cause `supervisor_exited`.

*Find the cause:*

```bash
sudo journalctl -u openshell-gateway --since -2h | grep 'extension bearer token'
timedatectl
sudo journalctl --since -24h | grep -E 'Time jumped|clock synchronization|System clock was stepped|Forward time jump|PM: suspend'
fort ledger query --stream system --kind clock_anomaly
```

*Fix:* it clears by itself when the gateway's delayed refresh runs: 48 minutes of running time after the previous refresh, plus any pause. Fort then stops and starts each sandbox that a failed start left in `Error`. To clear it now, restart the gateway, which restarts every agent:

```bash
sudo systemctl restart openshell-gateway
```

Restart at once if a credential rotation or a tighter policy must take effect now; otherwise wait for a quiet moment.

*Prevent:* do not suspend or pause the VM. Prefer chrony, which slews the clock, over systemd-timesyncd, which steps it (D18 warns). `fort up` starts the gateway after the clock is synchronised.

*Check:* D20 no longer fails (it warns until the journal lines are over an hour old), the ledger has a `runtime_recovered` entry for `gateway_extension_auth`, and pending agents settle at the next resync.

### The gateway signs with a key Fort does not hold

Every few minutes `fortd` compares the key the gateway signs its tool-call tokens with against the gateway key Fort holds.

*You see:* `sudo fort doctor` fails D20 with "the gateway signs with a key fortd does not hold (JWKS mismatch)". Governed tool calls fail.

*Fix:* run `sudo fort up`. It derives the gateway's public key and key id again from the key files. Then restart `fortd`:

```bash
sudo fort up
sudo systemctl restart fortd
```

If D20 instead says the check "is not running" or that the last comparison is too old, run `sudo fort doctor` again in a few minutes. If it persists, read `sudo journalctl -u fortd`.

*Check:* D20 shows "JWKS matches".

### The ledger may have been rolled back

`state.db` keeps a copy of where each ledger stream stood at its last signed checkpoint. At start-up `fortd` compares `ledger.db` with that copy. If `ledger.db` is behind it, someone may have put back an older `ledger.db` on its own, which would hide what happened since.

*You see:*

- `sudo fort doctor` fails D15 with "ledger rollback suspected since <time>".
- The `system` stream has a `ledger_rollback_suspected` entry that names each stream that is behind, with the sequence number `state.db` expected and the one `ledger.db` has.
- `fortd` keeps running and keeps recording. It does not refuse to start.

*What Fort does meanwhile:* the flag stays set across restarts, and D15 keeps failing even if retention later purges the entry. While it is set, `fortd` never overwrites the saved copy in `state.db`, so the evidence stays.

*Find the cause:*

```bash
fort ledger query --stream system --kind ledger_rollback_suspected
```

Compare the streams it names with your backups, and find out whether `ledger.db` was copied or restored without `state.db`. A restore of a whole backup (`sudo fort backup restore`) puts both databases back together and never flags. Until you have resolved it, treat the ledger as untrusted: verify an export offline with `fort ledger verify` and `--baseline` (see [The ledger](ledger.md)).

*Fix:* once you have found the cause and decided to keep the ledger as it is now, accept it:

```bash
sudo fort --socket ledger accept-heads
```

This runs on the local admin socket only, as root or a member of the `fort` group; it is refused over the network. Fort records a signed `ledger_heads_accepted` entry in the `system` stream, covers it with a checkpoint, then saves the current heads and clears the warning, in that order. If a step fails, the flag and the saved heads stay as they were. The command prints how many stream heads it saved and the entry's number. Run `sudo fort doctor` to see D15 pass. It refuses when no rollback is flagged.

Accepting is a decision that the ledger's current state is the truth, so do it only after you have compared it with your backups. Keep the evidence, and don't delete `state.db` to make the warning go away: that removes the copy that shows the rollback.

### A tool server will not start

*You see:* `fort tool list` shows the server crash-looping or failed, and `sudo fort doctor` fails D12.

*Find the cause:*

```bash
fort tool get <project>/<server>
fort tool logs <project>/<server> --failed-startup
```

`--failed-startup` reads the output Fort kept of the startup that failed, with secrets redacted, even though that container is gone or the previous version still serves. Fort keeps it in memory for 30 minutes. A restart of `fortd`, or replacing or removing the server, clears it, and a missing capture is refused, never guessed. It needs `tools:manage`. `fort tool logs <project>/<server>` without the flag reads the live container.

*Fix:* correct what the output shows, usually the image, its command or a missing tool secret, then apply the policy again.

*Check:* `fort tool get <project>/<server>` shows the server `READY`, and D12 passes.

### The Docker bridge address changed

D11 fails. Run `sudo fort up`. It writes the gateway configuration again, restarts the gateway, and recompiles every agent's policy; the agents are recreated.

### Calls are refused with `arc_fail_timeout` or `arc_fail_store`

*You see:* an agent's tool calls are refused with `arc_fail_timeout` or `arc_fail_store`, most often calls that open an approval or use a grant.

*Why:* Fort has `gate.deadline` (400 ms by default) to decide each call. Opening an approval and using a grant also write to Fort's store, and that write has `gate.store_timeout` (250 ms by default). A write that takes longer is `arc_fail_store`. A decision that runs past its deadline is `arc_fail_timeout`; for a call that opens an approval this includes the wait behind that agent's other approvals being opened, so a slow store can show up as `arc_fail_timeout` too. Either way the call is refused, never allowed, and the agent can retry.

*Find the cause:* usually a host whose CPUs are saturated or whose disk is slow, with many calls arriving at once. Check `uptime` and the disk, and read `sudo journalctl -u fortd`.

*Fix:* reduce the load, or give the VM more CPU or a faster disk. `fort up` has no flag for these two settings, and an edit by hand shows as [drift](#drift). `gate.store_timeout` may be 10 to 350 ms and must stay more than 10 ms below `gate.deadline` (50 to 450 ms); `fortd` refuses to start otherwise.

*Check:* the agent's calls are decided again, and `fort ledger query --agent <project>/<agent> --since 10m` shows no new `arc_fail_` denials.

## Backup and restore

Back up on a schedule and after every change you would hate to lose. The commands, what the archive holds and how to rehearse a restore are in [Install: Back up](install.md#8-back-up). Short form:

```bash
sudo fort backup create
sudo fort backup verify /var/backups/fort/<archive>
sudo fort backup restore /var/backups/fort/<archive>
```

A restore brings back the archived configuration with its addresses, so a new VM must have the same private IP as the old one ([Install: the address a restore needs](install.md#the-address-a-restore-needs)). The archive holds every key, so copy it off the VM and encrypt it there. A restore brings back an older ledger as it was; that sets the evidence back in time, and the ledger records the restore.

The archive is not encrypted, and it holds every key and secret Fort has. Store it as you would store a key: on an encrypted disk or in an encrypted bucket, with access limited to the few people who must restore.

A cloud disk snapshot of the VM also works as a backup, with two costs. Restoring one **sets the ledger back silently**: both databases come back together, so they agree and Fort flags nothing. Only `fort ledger verify --baseline` against an export you kept off the VM shows the missing entries ([What `--key` and `--baseline` buy you](ledger.md#what---key-and---baseline-buy-you)). It also briefly re-opens the relay's replay window, so a call that was attested before the snapshot could be accepted again. `fort backup restore` records the restore in the ledger and never lowers the relay's clock marks, and `fort backup` is the way to move Fort to another host.

The relay's clock marks (`/var/lib/fort/relay-high-water`) are never in an archive, and a restore never writes them, so it cannot lower them: the live file stays as it is, and on a new host the relay starts as on a first start. `fort backup create` and `fort backup restore` refuse a `fortd.toml` that moves that file.

## Stop everything

To stop one agent or all of them without stopping Fort:

```bash
fort agent stop <project>/<agent> --reason "<why>"
fort agent stop --all --reason "<why>"
```

A stopped agent stays stopped until someone releases it:

```bash
fort agent release <project>/<agent>
fort agent release --all
```

To stop the whole installation, use `sudo fort down` ([Install](install.md#stopping-fort)).
