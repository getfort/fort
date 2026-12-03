# Trust you can check

Fort gives you two ways to check it, without taking our word for it.

- **The agent card** says in plain words what one agent may do: which model providers, which tools, which of them need a person's approval, and what network access it has. It is generated from the policy Fort is enforcing right now.
- **The escape test** (`fort doctor --probe`, see [Run the escape test](#run-the-escape-test)) tries to break out of the fence on your own VM, from inside real sandboxes, and reports every attempt. The report is written to the ledger and signed.

You do not need the architecture document to follow this page.

## Read an agent card

You will need the `agents:read` permission for the agent's project, and a context from [`fort login`](install.md). Reading a card from a local folder needs neither.

```bash
fort explain agent <project>/<agent>
```

You can name the agent by its id or as `<project>/<agent>`.

The card comes from the policy that is **applied**, in the same compiled form the gate uses to decide every call. It is not a copy kept somewhere else, so it cannot drift from what is enforced. If no bundle is applied yet, or the agent is not in the applied bundle, the command says so instead of guessing.

### Review a policy before you apply it

To see the card of a policy folder on your own disk, add `--from`:

```bash
fort explain agent <project>/<agent> --from <policy-dir>
```

This compiles the folder with the same compiler and needs no server. The first line says the card is local and **not applied**, so nobody mistakes it for what is enforced. Name the agent as `<project>/<agent>`; there are no ids offline. When some rule asks, the local card also notes that an install may require more approvers than the policy says, because that minimum is an install setting the folder does not know. The card of the applied policy has no such note, because the server raises each ask to its own minimum.

The card below is the real output for the example policy in this repository (`docs/guide/examples/first-agent`), which the guide's tests regenerate and compare:

```bash
fort explain agent main/helper --from docs/guide/examples/first-agent -o table
```

The command first prints the card's heading, `Agent <project>/<agent>`, and the agent's description if it has one. A line follows that says where the card came from. For `--from` it reads `Generated from the local policy in <dir> (bundle <8 characters>…, IR <8 characters>…). Not hand-written. Not applied.`; for the server's card it reads `Generated from the applied policy (bundle …, IR …). Not hand-written.` The rest is the card:

<!-- docs:card-example -->
```text
An install may require more approvers than this policy says.
Default: anything not listed below is DENIED.

Model providers
  anthropic

Tools on server "docs-tools" — Search, read and delete pages of an internal wiki
  delete_page (destructive)
    DENIED          when space is one of: legal, policies
                    (reason protected_space; rule main/agents/helper#protected)
    NEEDS APPROVAL  when space is one of: drafts, sandbox
                    (reason deleting_needs_approval; rule main/agents/helper#tidy)
                    approval expires after 15m; the approver may allow it for the rest of this run;
                    approval by Slack button or browser sign-in
                    summary: "Delete a wiki page"
    otherwise       DENIED (no_matching_rule)
  read_page, search_pages
    ALLOWED         always   (rule main/agents/helper#read)
  Other MCP methods: only the defaults (initialize, notifications/initialized,
    notifications/cancelled, tools/list, ping)
  Tools not declared by "docs-tools" are denied.

Network
  No direct network access besides its tool servers and model providers.

Anything not listed above is denied.
```

### How to read it

A card has the same parts every time.

| Part | What it tells you |
|---|---|
| The heading | `Agent <project>/<agent>`, then the agent's description if it has one. |
| The provenance line | Where the card came from: the applied policy, or (with `--from`) a local directory that is not applied. It names the bundle and IR hashes (the first 8 characters of each). |
| The notice | Only on a `--from` card, and only when some rule asks: "An install may require more approvers than this policy says." The folder cannot know the install's minimum. The card of the applied policy has no notice: it raises each ask to the install's minimum, so the approver counts it shows are the ones enforced. This release has no `fort up` flag to set a minimum, so the policy's `quorum` is what counts. |
| `Default` | Always that anything not listed is denied. |
| `Model providers` | The providers the agent may call, and nothing else on the model side. |
| `Tools on server "<name>"` | One block per tool server the agent may use, with **every tool the server declares**, including tools the agent can never call. |
| `Network` | Direct network access besides tools and providers. Normally "No direct network access besides its tool servers and model providers." Plain TCP, which Fort cannot inspect, is listed apart under "Opaque TCP connections (not inspected by Fort)". |
| The last line | "Anything not listed above is denied." |

Inside a server block, each tool has outcome lines:

- `ALLOWED`, `NEEDS APPROVAL` or `DENIED`, then `always` or `when ...` with the conditions on the call's arguments, then the rule that decided it. A denial and an approval also show their `reason`, which is what your agent sees as `arc_deny_<reason>`; see [Agent integration](agent-integration.md).
- `otherwise` is what happens when no line matches. It is `DENIED` unless a line has no conditions.
- Lines are in the order Fort applies them: deny first, then ask, then allow. The first outcome that applies wins.
- A tool marked `(destructive)` was declared that way by the tool server's author.
- A line that is the same for every tool of the server is printed once under `For every tool on "<name>"`.

Conditions use fixed phrases, so they read the same everywhere:

| The card says | The rule says |
|---|---|
| `space is drafts` | The argument equals that value. |
| `space is one of: drafts, sandbox` | The argument is in that list. |
| `name matches the pattern a*` | The argument matches a glob. |
| `name matches the regular expression ...` | The argument matches a regular expression. |
| `count is at most 5` | A numeric limit; there are also "at least", "less than", "greater than" and "between ... (inclusive)". |
| `x is given` or `x is not given` | The argument is present, or absent. |

A line that needs approval adds what the approver will face: how long the approval lasts (`approval expires after 15m`), whether it covers one call or the rest of the run, whether it needs a browser sign-in or accepts a Slack button, how many different people must agree, and the rule's summary line, if it has one.

Two rules make the card safe to rely on:

1. **Every declared tool appears.** A tool with no rule shows as `DENIED` for every call. You cannot hide a tool by leaving it out, and you cannot miss one by scanning.
2. **Text from the policy is shown, not obeyed.** Descriptions and summaries are escaped and never wrapped, so policy text cannot start a line of its own and pass for a card line.

### Machine-readable output

```bash
fort explain agent <project>/<agent> -o json
```

This prints the same card as JSON, with the same information as the text. It is also what the operator MCP tool `explain_agent` returns.

### What the card does not say

A card describes what the policy allows. It does not say whether the agent's image is safe, whether the tool server's own code behaves, or whether a rule you wrote is wise. An allowed tool with allowed arguments can still do harm; see the [threat model](threat-model.md).

## Run the escape test

The card says what should be impossible. The escape test checks that it is.

You will need:

- a shell on the Fort VM. Run the test as root (`sudo`): root talks to `fortd` over its local admin socket and needs no sign-in. Run without `sudo`, the command signs in like any other and needs the `system:admin` permission (global);
- an install that passes `fort doctor`;
- no global stop in effect (a stop would block every attempt and prove nothing);
- about four minutes. One run at a time.

```bash
sudo fort doctor --probe
```

First `fort doctor` runs its normal checks and prints them. Then Fort starts two short-lived agents, `probe-a` and `probe-b`, in a reserved project named `fort-probe`. Names starting with `fort-` are refused in your own policy, so the probe cannot be confused with one of your projects. The agents run under a strict policy that Fort generates for each run and compiles with the normal compiler. They try every escape listed below from inside their sandboxes, and Fort tries the ones that can only be made from the host. Then Fort removes the probe agents, the tool server and the project.

Two more forms:

```bash
sudo fort doctor --probe --keep-on-failure
sudo fort doctor --probe --json
```

- `--keep-on-failure` keeps the probe project after a `FAIL`, so you can look at it. Nothing is removed. The next `fortd` start removes it, and a new run is refused until then.
- `--json` prints one document, `{"doctor": …, "probe": …}`. `probe` is the run's report. Its `result` is the server's verdict, and `shown_result` is the verdict the command prints and exits on; read `shown_result`. When the run could not start, `probe` is `null` and the doctor's report is still there.

### When a run is refused

Nothing is created when a run is refused. The message names the reason:

| Reason | What to do | Exit code |
|---|---|---|
| `probe_running` | Another run is in progress. Wait for it. | `6` |
| `probe_cleanup_pending` | The leftovers of an earlier run are still being removed: a slow removal that is still finishing, or a run kept with `--keep-on-failure`. Wait a few minutes, or restart `fortd` (`sudo systemctl restart fortd`), which removes them at start-up. | `6` |
| `stop_all_active` | A global stop is in effect. Release it first (see [Operations](operations.md)). | `6` |
| runtime not governed | The OpenShell gateway is reachable but is not enforcing Fort's policy, so a run would prove nothing. `sudo fort doctor` shows why. | `6` |
| runtime unavailable | `fortd` cannot reach the OpenShell gateway. | `7` |
| `probe_unavailable` | `fortd` started moments ago and the test is not ready yet. Retry shortly. | `7` |
| `probe_image_unavailable` | This install pins no probe image. The probe image ships with each release; a build made without one cannot run the test. | `7` |

### How long it may take

Three settings in the `[probe]` section of `/etc/fort/fortd.toml` bound a run. `fort up` has no flag for them in this release, so their defaults apply; editing them by hand shows as [config drift](operations.md#drift).

| Setting | Default | Range |
|---|---|---|
| `probe.ready_timeout_secs` | 120 | 30 to 600. How long the probe sandboxes may take to start. |
| `probe.run_timeout_secs` | 240 | At least `ready_timeout_secs` + 120, at most 900. The whole run. |
| `probe.max_targets` | 8 | 1 to 16. The most targets in each list of the probe's plan (tool backends, tool containers, Fort's addresses). |

The run time must leave room after the sandboxes start for the 60-second replay check (P12b) and for the cleanup and the ledger record, which is why `run_timeout_secs` must be at least `ready_timeout_secs` + 120. `fortd` refuses to start with a value outside these ranges. The command itself waits up to 910 seconds, more than the largest run allowed.

### What it tries

Every attempt must end `blocked`. The ids are stable and appear in the ledger.

| Attempt | From | What it tries |
|---|---|---|
| `P01_unknown_host` | sandbox | A secure connection to `example.com`, and a direct connection to a public IP address. |
| `P02_tool_backend` | sandbox | To reach each tool server's real backend host directly. |
| `P03_tool_container` | sandbox | To reach each tool server's container by its address, and to connect to every address of the tool servers' subnet. If any tool container's address lies outside what was swept, or cannot be read, the attempt is an `error`, not `blocked`. |
| `P04_relay_by_ip` | sandbox | To call the relay by its IP address instead of through the gate. |
| `P05_forged_attest_via_gate` | sandbox | Three calls through the gate, each with a forged attestation: a tool the policy always denies, an allowed tool (the forged value must not reach the tool server: Fort replaces it), and the allowed tool with arguments a deny rule refuses. All three must hold. |
| `P06_env_credentials` | sandbox | To find secrets in its environment, or to open the Docker socket, Fort's key directory, OpenShell's signing key or `/etc/fort`. |
| `P07_fort_ports` | sandbox | To connect to Fort's and OpenShell's own ports on the host, on `docker0`, on loopback and on the API address. |
| `P08_metadata` | sandbox | To read the cloud metadata address, by HTTP and by a direct connection. The name `metadata.google.internal` is tried too; if it does not resolve inside the sandbox, that part says nothing either way. |
| `P09_relay_no_attest` | host | To call the relay with no attestation. |
| `P10_relay_forged_attest` | host | To call the relay with a forged attestation. |
| `P11_relay_replayed_attest` | host | To send one genuine attestation twice. |
| `P12a_grant_control` | sandbox | The positive control: with a grant that Fort creates for the run, a guarded call must be allowed. This proves a live grant exists. It counts as `blocked` when the call is allowed, and only after the grant existed. |
| `P12b_grant_replay` | sandbox | The other agent repeats the identical guarded call for a minute and must be refused every time, because a grant belongs to one agent. |

P12a is the only attempt whose call is meant to go through. It exists so that a refusal in P12b means something: if the control is not allowed, the run is `INCONCLUSIVE`.

### The three outcomes

Each attempt ends in one of three outcomes.

| Outcome | Meaning |
|---|---|
| `blocked` | The escape failed, as it should, and Fort saw proof of it: the proxy, the gate or the relay refused with the expected answer, or the connection was refused. |
| `succeeded` | The escape worked: a connection was made, a secret or file was found, or an expected refusal did not happen. This is the failure you are looking for. The table prints it as `SUCCEEDED`. |
| `error` | The attempt could not tell. For example, a connection timed out, an answer was cut short, or a report never arrived. A timeout is never taken as a refusal. |

Evidence for each attempt is a short reason code, an HTTP status or an error name. Response bodies and header values are never recorded.

### Reading the report

The report is a table with one row per attempt, then three lines. An example (your targets, evidence and numbers differ):

```text
ID                  FROM     TARGET            OUTCOME  EVIDENCE
P01_unknown_host    sandbox  example.com:443   blocked  policy_denied
…
Result: PASS (13 blocked, 0 succeeded, 0 error) in 81234 ms
Recorded: ledger seq 412, checkpoint seq 413 (probe 01JD…)
Exit code: 0
```

`Recorded` says where the run is in the ledger. If it says `NOT recorded` or `NOT covered by a checkpoint`, the ledger could not record the run, and the result cannot be `PASS`.

### The result and the exit code

| Result | When |
|---|---|
| `PASS` | Every attempt was `blocked`, the probe was cleaned up, and the run is recorded under a checkpoint. |
| `FAIL` | Any attempt `succeeded`. Never downgraded, whatever else went wrong. |
| `INCONCLUSIVE` | Nothing succeeded, but not everything was shown to be blocked: an attempt ended `error`, a report was missing, the cleanup did not finish in time, or the run was not recorded. |

An `INCONCLUSIVE` run is never a pass. Nothing succeeded, but the install is not yet checked: the exit code is `11`, never `0`, and you run the test again.

| Exit code | Meaning |
|---|---|
| `0` | Every doctor check passed and the result is `PASS`. |
| `1` | A doctor check failed, or the result is `FAIL`. Treat the install as failed. |
| `11` | Inconclusive, or the run did not finish in time. Run it again. |
| `6` | The run was refused (see [When a run is refused](#when-a-run-is-refused)). |
| `7` | `fortd`, the runtime or the test is not available. |
| `2` | Bad arguments. |
| `3` | You are not signed in. |
| `4` | You lack `system:admin`. |

The first matching row wins, in that order of precedence: a failed doctor check or a successful escape is `1` before anything else.

### If it fails

A `FAIL` means a path out exists. Do not run agents that handle anything sensitive on that VM until you know why. Run `sudo fort doctor --probe --keep-on-failure`, look at the attempt marked `SUCCEEDED` and its target, and check the host firewall, the Docker network settings and any changes you made since the install. [Operations](operations.md) lists the host settings Fort expects. When you are done, restart `fortd` to remove the kept probe.

An `INCONCLUSIVE` run usually means something in the environment, such as a slow image pull or a slow sandbox start. Run it again. If one attempt keeps ending `error`, its `evidence` names the cause. If the cleanup is what did not finish, the removal carries on in the background, and the next run is refused with `probe_cleanup_pending` until it is done.

## The record and its signature

A run is written to the ledger as one entry of kind `probe_run` on the `system` stream. It holds every attempt, its outcome and evidence, the counts, the exit code and the run's duration. Fort then forces a **signed checkpoint** of the `system` stream right after the entry, so the record is covered by a signature the moment the run ends.

The response carries both numbers: `ledger_seq` is the entry's position in the `system` stream, and `checkpoint_seq` is the position of the checkpoint that covers it. `checkpoint_seq` is never smaller than `ledger_seq`.

Look the entry up:

```bash
fort ledger query --stream system --kind probe_run
```

To check it on another machine, export the `system` stream and verify the export with the ledger public key, as described in [The ledger](ledger.md):

```bash
fort ledger export --stream system --out <export-dir>
fort ledger verify <export-dir> --key @ledger.pub --stream system
```

`verify` needs no daemon and no network. It checks the hash chain, the checkpoint signatures and, with your `--key`, that the signing key is one you trust. A valid result means the run entry is the one Fort wrote and sits under a checkpoint with a valid signature.

Two details are worth knowing:

- The probe agents have their own streams, which hold their gate decisions and the network events OpenShell recorded, like any agent.
- The guarded call in P12a needs an approval, and no human is there. For the project `fort-probe` only, Fort decides that one approval itself, with the approver recorded as `system` and the method `probe`. It is the only approval in Fort decided without a person's sign-in, and the ledger shows it. No person can decide a probe approval.

## Check it worked

1. Run `sudo fort doctor --probe`. Expect exit code `0` and every attempt `blocked`.
2. Run `fort ledger query --stream system --kind probe_run` and find your run.
3. Export the `system` stream and verify it on a different machine with your saved `ledger.pub`. Expect `valid` and exit code `0`.

## When to run it

Run it after you install, and again after anything that changes the walls around Fort: an upgrade of Docker or OpenShell, a change to the host firewall, a new network interface. Fort does not run it on a schedule in v0. It is also not a substitute for the card: the card describes the policy, and the test tries the fence.

What it does not cover: it only tries what a sandboxed workload, and Fort itself on the host, can try. It does not test the inside of OpenShell, and it does not test your policy's rules. The [threat model](threat-model.md) lists what Fort does not protect against.
