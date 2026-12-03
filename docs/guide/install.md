# Install Fort on one VM

This page takes you from an empty Ubuntu VM to a running Fort with your first governed agent. It takes an afternoon. You do not need to read the architecture doc.

You install on **one VM**. `fort up` installs the pinned OpenShell gateway, creates Fort's keys and certificates, writes the configuration, starts two services under systemd (`fortd`, the Fort daemon, and `openshell-gateway`), sets up a small firewall table and runs a health check. After that, nobody needs to log in to the VM for daily work: you use the `fort` command from your own machine.

## What you need

- An Ubuntu 24.04 LTS VM, x86_64 or arm64, with root access (`sudo`). Other distributions, other versions and macOS are not supported in this release ([Support matrix](support-matrix.md)).
- Docker Engine 28.0 or later, running, with the default `bridge` network.
- At least 10 GiB free on the disk that holds `/var/lib` and on the disk that holds Docker's data.
- Free ports: 7443, 7444, 7417, 7449, 7450 and 17670 to 17672, and 7451 for the console unless you pass `--no-console`. Fort listens on them; only 7443 (and 7451, for the console) is for people.
- Clock sync (chrony or systemd-timesyncd). Step-up sign-ins check the time, so a wrong clock breaks approvals.
- Outbound access from the VM to your identity provider, to the model providers you use, to the image registries you pull from (`ghcr.io` and `nvcr.io` for the pinned images) and, for the install itself, to GitHub releases. Air-gapped installs are covered below. Fort contacts nothing else; the full list is in the [Threat model](threat-model.md).
- A way for people to sign in, for the people who will approve actions: your company login (OIDC), or Fort's own [local accounts](local-accounts.md) (`sudo fort up --local-auth`, a username and password that Fort keeps, no identity provider needed). You can install with neither (with `--no-console`) and add one later, but you cannot apply your first agent until a person can sign in: an apply that adds an agent needs a person to confirm it ([section 6](#6-your-first-agent)).

Your cloud firewall or security group should allow inbound TCP 7443 from your operators and CI, plus SSH as your policy requires. Nothing else needs inbound access.

On AWS or Google Cloud you can let Fort's [Terraform templates](../../deploy/terraform/customer/README.md) do this for you: they create one x86_64 VM, run `fort up`, and set up the HTTPS console and your company login. Follow their README, not this page, when you use them.

## 1. Put `fort` on the VM

**You will need:** the VM, shell access to it, `git`, a C compiler (the `build-essential` package) and [rustup](https://rustup.rs). Signed release downloads are not available yet; until then you build the two programs from the release's source.

In a checkout of the release you are installing, on the VM or on another Linux machine of the same CPU type:

```bash
cargo build --release -p fort -p fortd
```

The checkout pins its Rust version (1.95.0), and rustup installs it when the build starts. To serve the [console](console.md), run `cargo xtask console build` first (it needs exactly Node.js 22.23.4 and pnpm 10.28.0), then the `cargo build`: without it the console page says "console not built". The two programs are `target/release/fort` and `target/release/fortd`. Keep them together, and from the same build: `fort up` looks for `fortd` next to the `fort` that runs it, copies both to `/opt/fort/releases/<version>/bin/` and links `/usr/local/bin/fort` and `/usr/local/bin/fortd` to them. Copy them to the VM if you built elsewhere.

**Check it worked:** run `target/release/fort --help`. It lists the commands. Until `fort up` has made its link, give the full path to `fort` in the next section, for example `sudo target/release/fort up --dry-run --no-console`. On a VM that already runs Fort, `fort` is the version installed now, not the one you just built: see [Move to a new version](#move-to-a-new-version).

## 2. Run `fort up`

**You will need:** root, and from the previous section a `fort` that runs.

A fresh install turns the [operator console](console.md) on, and the console needs your company login. So `fort up` needs either the login or `--no-console`, and it refuses before it changes anything if it has neither. A dry run refuses the same way, so give it the flags you will use.

First look at the plan. `--dry-run` prints every step as `skip`, `create` or `update` and changes nothing.

```bash
sudo fort up --dry-run --oidc-issuer <issuer-url> --oidc-client-id <client-id>
```

Then install. On the VM, with your company login:

```bash
sudo fort up --oidc-issuer <issuer-url> --oidc-client-id <client-id>
```

Without a company login yet, turn the console off: `sudo fort up --no-console` (and `sudo fort up --dry-run --no-console` for the plan). With no login you can install, create a project and add a provider, but not apply an agent. Add the login later with `sudo fort up --oidc-issuer <issuer-url> --oidc-client-id <client-id> --console`, which also turns the console on. Run `fort up` with `sudo` from your own account, not from a root shell: `fort up` writes the first admin token into the credential file of the account that ran `sudo`.

| Flag | What it does |
|---|---|
| `--api-addr <ipv4>` | The address the API listens on (port 7443). Default: the primary IPv4 of the default-route interface. Never `0.0.0.0`. Use `127.0.0.1` with SSH port forwarding for the most locked-down setup. |
| `--api-name <dns>` | An extra DNS name for the API certificate. Repeat it for several. |
| `--oidc-issuer <url>`, `--oidc-client-id <id>` | Your OIDC issuer and its client. Give both. Add `--oidc-audience <aud>` and `--oidc-groups-claim <claim>` if your IdP needs them. |
| `--slack-app-token-file`, `--slack-bot-token-file`, `--slack-app-id`, `--slack-team-id`, `--slack-default-channel` | Turn on approvals from Slack. Give all five the first time. See [Approvals](approvals.md#approve-from-slack). |
| `--console`, `--console-listen`, `--console-public-url`, `--console-tls-cert`, `--console-tls-key`, `--console-environment-name`, `--console-oidc-client-id`, `--console-oidc-client-secret-file`, `--no-console` | The operator console. See [Console](console.md#turn-it-on). |
| `--step-up-client-id <id>`, `--step-up-client-secret-file <file>`, `--no-step-up-client-secret` | The client for the approval sign-in, for an identity provider that needs a secret (Google). See [Approvals](approvals.md#set-up-your-identity-provider-for-the-step-up). |
| `--ledger-retention-days <n>` | How long the ledger keeps entries: 0 keeps everything (the default), otherwise 30 to 36500 days. See [Operations](operations.md#disk-full). |
| `--firewall nftables\|none` | Default `nftables`: Fort adds its own table (`inet fort`) and changes nothing else. |
| `--openshell-tarball <path>`, `--images-dir <path>` | Offline install: a local copy of the OpenShell gateway tarball (its hash is still checked) and `docker save` archives of the pinned images. |
| `--override-check <check-id>` | Go on although one prerequisite fails. It is recorded. Use it only when you know why the check is wrong for your VM. |
| `--yes` | Do not ask questions. |

Your `--api-name` values, OIDC, Slack, console, step-up and retention settings are remembered, so a later `sudo fort up` does not need them again. A flag you give again replaces the remembered value.

`fort up` prints one line per item as it goes. When it finishes it prints where the API is and the fingerprint of Fort's own certificate authority, which you will check at your first login:

```text
Fort is running.
  API:            10.0.1.12:7443
  CA fingerprint: <sha256 fingerprint>
Next: `fort login`, `fort provider add`, `fort init`.
```

If a prerequisite fails, `fort up` stops before changing anything and exits with status 3. The check ids are:

| Id | Passes when |
|---|---|
| `os` | Ubuntu 24.04. |
| `arch` | x86_64 or aarch64. |
| `systemd` | systemd 255 or later is PID 1. |
| `kernel` | Linux 6.2 or later. |
| `landlock` | The Landlock security module is on. |
| `cgroup2` | The unified cgroup hierarchy is mounted. |
| `docker` | Docker Engine 28.0 or later on cgroup v2 with the `overlay2` storage driver. |
| `docker0` | The default bridge exists, has an IPv4 gateway and is up. |
| `glibc` | glibc 2.28 or later. |
| `disk` | 10 GiB free. |
| `ports` | Fort's ports are free or already held by Fort's own services. |
| `subnet` | The tools subnet (default `172.30.0.0/24`) overlaps no Docker network or route. `fort up` picks the next free `/24` if it does. |
| `time` | The clock is synchronised. Warns only. |
| `apparmor` | Reports the user-namespace restriction. Warns only. |

`fort up` is safe to run again. It skips what is already right, replaces a file only when its content should change (the old one is kept under `/var/backups/fort/<time>/`) and never overwrites a key.

**Check it worked:**

```bash
sudo fort doctor
```

```text
ID   CHECK                RESULT  DETAIL
D02  versions             ok      fort <version> / openshell 0.1.9 (pinned pair)
D05  listeners            ok      7443@10.0.1.12 7444,7417,7449,17670-17672@127.0.0.1 7450@172.17.0.1 7451@127.0.0.1 console; <n> sockets
...
schema: state.db <n>/<n>, ledger.db <n>/<n> (applied/supported)
0 failed, 0 warnings
```

Every row should be `ok` or `info`, and the last line should say `0 failed`. A `FAIL` row ends with the fix to try. [Operations](operations.md) explains each check.

### What `fort up` created

| Where | What |
|---|---|
| `/opt/fort`, `/opt/openshell` | The `fort`, `fortd` and `openshell-gateway` programs, one directory per version. |
| `/etc/fort`, `/etc/openshell` | Configuration. `fort up` writes these files. Do not edit them by hand: `fort doctor` reports a hand edit as config drift and the next `fort up` writes the file again. |
| `/var/lib/fort` | The two databases, the keys and the certificates. Back it up (below). |
| `/var/backups/fort` | Backups of files `fort up` replaced, and the archives `fort backup create` writes. |
| `fortd.service`, `openshell-gateway.service`, `fort-firewall.service` | The three systemd units. |
| `fort`, `openshell` users | The two service accounts. Both can use Docker, which is root-equivalent on that host. |

`fort up` also holds the installed Docker packages (`apt-mark hold`), because restarting Docker restarts every agent. Apply Docker security updates deliberately, in a quiet moment: `sudo apt-mark unhold <pkg>; sudo apt-get install <pkg>; sudo fort up`. `fort up` holds the packages again. `fort doctor` (D21) warns when a held package has an update waiting and prints these steps.

## 3. First sign-in with the bootstrap token

**You will need:** the account that ran `sudo fort up`.

> **Installed with `--local-auth`?** Then there is no bootstrap token. `fort up` created a first administrator and left a one-time password file instead; follow [Local accounts](local-accounts.md) for the first sign-in and come back to [section 5](#5-add-a-model-provider). Operational scripts then use an [operational account](local-accounts.md#an-operational-account-for-scripts), not `bootstrap-admin`.

`fort up` created a service account called `bootstrap-admin`, gave it the `admin` role and wrote a 24-hour token into your account's Fort credential file under the context name `local`. The token is never printed. Use it with `--context local`:

```bash
fort --context local whoami
```

The answer shows `bootstrap-admin` and a binding `admin@global`.

The token is for installing. In the next section you add people with company logins, and then you let the bootstrap account go. If the token expires first, issue a new one:

```bash
sudo fort up --reissue-bootstrap-token
```

The bootstrap account cannot approve anything, on purpose: an approval needs a person to sign in. See [Approvals](approvals.md).

## 4. Sign in with your company login

No identity provider? Skip this section and use [local accounts](local-accounts.md) instead. You can add a company login later; both kinds of sign-in can run side by side.

**You will need:** `fort up` run with `--oidc-issuer` and `--oidc-client-id`, and an OIDC client at your IdP that allows the device authorization grant. [Approvals](approvals.md) lists what to set at Google and Keycloak, and the [Support matrix](support-matrix.md) says which IdPs were tested.

From your own machine (install the same `fort` release there), point at the VM and sign in. The first login pins Fort's certificate authority. Compare the fingerprint it shows with the one `fort up` printed. Pass `--ca-fingerprint <sha256>` to have the CLI check it for you.

```bash
fort login --server <api-addr>:7443
```

```text
signed in as <your name> (<principal id>)
```

Fort's API address is private by default. Your machine must reach it over your VPN, a VPC peering or an SSH tunnel.

You are a new person with no role yet. On the VM, as the account that ran `sudo fort up`, give yourself `admin`. The issuer is called `default`; the subject is your OIDC `sub` claim:

```bash
fort --context local role bind admin --oidc default/<your-sub> --scope global
```

Other roles (`operator`, `approver`) and per-project bindings are in [Roles and access](rbac.md).

**Check it worked:**

```bash
fort whoami
```

The bindings row now says `admin@global`. Keep the bootstrap account for now: sections 5 to 7 use it through `--context local`. The last section tells you when to remove it.

Slack approvals are optional. `fort up` turns Slack on when you give it the Slack app's two tokens and its ids; [Approvals](approvals.md#approve-from-slack) lists what you need. Without Slack, people decide approvals in the CLI, the console or an MCP client.

## 5. Add a model provider

**You will need:** an API key for a model provider, in a file only you can read (or ready to type).

Fort never takes a key as a command-line argument. It reads it from a file, an environment variable or standard input, or, when you give none of those at a terminal, asks for it at a hidden prompt. It passes the key straight to the OpenShell gateway, which holds it. Your agents see a placeholder, never the key.

A provider belongs to a project, and a project must exist before you can register one. Create the `main` project first and wait for it:

```bash
fort --context local project create main --wait
```

Then register the provider:

```bash
fort --context local provider add anthropic --project main --api-key-file <key-file>
```

The six provider kinds and what each needs are in the [Support matrix](support-matrix.md).

**Check it worked:**

```bash
fort --context local provider list --project main
```

The provider appears with the state `ready`. Delete the key file when you are done with it.

## 6. Your first agent

**You will need:** a container image for your agent and one for a tool server, both pinned by digest (`name@sha256:...`); a token or key for the tool server if it needs one; and your own company login with the `admin` role ([section 4](#4-sign-in-with-your-company-login)), because a person has to confirm the first apply.

A policy repository is the only thing you edit. It is a directory of YAML files that you keep in git. `fort init` writes the smallest one:

```bash
fort init my-fort
```

That creates `my-fort/fort.yaml` and one project, `main`. Add your agent and its tool server as files under `my-fort/projects/main/`:

```text
my-fort/
  fort.yaml
  projects/main/
    project.yaml
    agents/<agent>.yaml
    tool-servers/<server>.yaml
```

What goes in each file is in the [Policy reference](policy-reference.md). For a complete small example that allows reading, asks before deleting and denies deleting in protected places, copy [the first-agent example](examples/first-agent/projects/main/agents/helper.yaml) and its [tool server](examples/first-agent/projects/main/tool-servers/docs-tools.yaml), then replace the two images with yours. What your agent image has to do is in [Agent integration](agent-integration.md).

If a tool server needs a secret, store it. The value comes from a file, never from the command line:

```bash
fort --context local tool secret set main/<secret-name> --kind opaque --from-file <secret-file>
```

Check the repository on your machine, with no server needed:

```bash
fort policy validate my-fort
```

Then apply it. An apply replaces the whole active policy, so the repository must hold every project you want to keep.

An apply that widens what agents may do needs a person's fresh sign-in, and your first apply is one: it adds agents. The bootstrap account is a service account and cannot sign in, so without help its apply stops with `step_up_unavailable` (exit 6). A person with a company login pre-approves the bundle first. From your own machine, signed in as in section 4:

```bash
fort apply --pre-approve my-fort
```

This asks you to sign in at your identity provider with a code (the same device sign-in as an [approval](approvals.md#the-step-up); the client needs the device grant, see [identity provider setup](approvals.md#set-up-your-identity-provider-for-the-step-up)) and applies nothing. It ends with `Pre-approved bundle <hash> on <active bundle> until <time>`. Your account needs `policy:apply` on the project, plus `agents:create` and `tools:manage` (the `admin` role holds all three). The pre-approval is for this exact repository, over the policy that is active now, usable once, and lasts 24 hours. If you change the repository or the active policy changes, pre-approve again. Add your agent and tool-server files first: a repository that widens nothing, such as the empty one `fort init` writes, is refused with `no_widening`, because it needs no sign-in.

**With local accounts** the person has no identity provider and cannot sign in from the CLI, so the pre-approval is made in the console: a service account (the [operational account](local-accounts.md#an-operational-account-for-scripts)) runs `fort apply --pre-approve --approver <login> my-fort`, which prints a link for that person and waits. They open it while signed in, check the change shown, confirm with their password, and the service account then runs `fort apply my-fort` once. See [Local accounts](local-accounts.md).

Now the bootstrap account applies it:

```bash
fort --context local apply my-fort --wait
```

`apply` shows what will change, asks you to confirm and then waits until the agent has settled. Add `--yes` to skip the question, `--dry-run` to check without changing anything. You can also apply as yourself, with `fort apply my-fort --wait`: it asks for the same sign-in, then applies.

Whoever applies a change, and whoever pre-approves it, cannot approve that agent's risky calls afterwards. You pre-approved (or applied) this change, so you cannot decide this agent's approvals: another person with `approvals:decide` in the project must. An install with only one person cannot approve calls for an agent that person deployed, and no setting changes that. See [Approvals](approvals.md#who-may-decide).

**Check it worked:**

```bash
fort --context local agent list
fort --context local explain agent main/<agent>
```

The agent should be `running`. The second command prints the agent card: everything this agent may do, in plain words, with every tool it can reach.

## 7. See Fort decide

Make your agent call one of the tools your policy allows, and one it denies, then read the record:

```bash
fort --context local ledger query --agent main/<agent> --limit 20
```

Each decision shows the rule that made it and a reason code. When a rule says `ask`, an approval appears:

```bash
fort --context local approval list --state pending
```

How a person decides it, and what the agent sees while it waits, is in [Approvals](approvals.md) and [Agent integration](agent-integration.md). If you pre-approved the apply in section 6, the decision is refused for you: another person decides it. To prove the record has not been changed, see [The ledger](ledger.md).

## 8. Back up

**You will need:** root on the VM, and somewhere off the VM to keep the file.

A backup holds both databases, the keys and certificates, the configuration and the gateway's own state. **It contains every key and secret.** Keep it encrypted and off the VM. Restore needs it if the VM is lost.

```bash
sudo fort backup create
```

```text
backup written to /var/backups/fort/fort-<host>-<time>.tar.zst (0600 root)
```

The archive is readable by root only. `--out <file>` chooses another path; an existing file is never overwritten. `fort backup create` refuses while ledger entries are waiting to be written; start `fortd` once and try again.

Check an archive without touching the system. It checks every file against the archive's manifest and runs the databases' own integrity checks:

```bash
sudo fort backup verify /var/backups/fort/<archive>
```

```text
<archive> verifies: <n> files, sha256 <hash>
```

Restore stops Fort, replaces its files and starts it again. It first checks the archive, and refuses an archive from another Fort `major.minor` or another OpenShell version: install the matching release first. On a new VM, that means sections 1 and 2 of this page with the same release (and the flags you used the first time, such as `--oidc-issuer`, `--oidc-client-id` or `--no-console`), and then the restore. The new VM must have the same private IP address as the old one: see [the address a restore needs](#the-address-a-restore-needs). The files it replaces are kept in `/var/backups/fort/pre-restore-<time>/`, and a restore that fails half way puts the original files back.

```bash
sudo fort backup restore /var/backups/fort/<archive>
```

If a restore was interrupted, for instance by a power loss, put back what it had moved:

```bash
sudo fort backup restore --revert-unfinished
```

After a restore, run `sudo fort doctor`. Restoring an old archive also restores the old ledger; the ledger records that a restore happened. Rehearse a restore before you need it, on a VM that has the same private IP address as the original (see below). `fort backup verify` checks an archive without needing one.

### The address a restore needs

A restore puts back the archived `fortd.toml`, `install.json` and gateway configuration exactly as they were. They record the addresses the original VM used: the API address (its private IP), any console address that is not loopback, and the Docker bridge address (`docker0`, normally `172.17.0.1` on a stock Docker). The files are not rewritten for the machine you restore onto. If the new VM does not have those addresses, `fortd` cannot bind them, so the restore fails and puts the original files back. Installing the new VM with a different address first does not help, because the restore overwrites the files you wrote.

So **a VM that takes a restore needs the same private IP address as the VM the archive came from.** On AWS, Google Cloud or OCI, reserve the private address, or give the same private address to the new VM's network interface, before you restore. Stop the old VM first: two machines cannot hold one address. There is no supported way in this release to restore onto a different address, and this guide does not describe one.

## Move to a new version

This release has no `fort upgrade` or rollback command. You move to a new version by installing it over the old one with `fort up`. Your databases, keys, configuration and remembered settings stay; `fort up` adds the new programs next to the old ones and switches to them.

**You will need:** root on the VM, the new release's `fort` and `fortd` built or copied there as in [section 1](#1-put-fort-on-the-vm), kept together and from the same build, and room for a backup.

1. Back up first, and check the archive. A backup made now is for the version you run now: restore refuses an archive from another `major.minor`, so keep it until you have seen the new version work.

   ```bash
   sudo fort backup create
   sudo fort backup verify /var/backups/fort/<archive>
   ```

   Copy the archive off the VM (see [Back up](#8-back-up)).

2. Run `fort up` from the **new** build, by its full path. Do not type `fort`: on this VM that is `/usr/local/bin/fort`, the old version, and `fort up` installs the version of the `fort` that runs it, with the `fortd` beside that one.

   ```bash
   sudo <new-checkout>/target/release/fort up --dry-run
   sudo <new-checkout>/target/release/fort up
   ```

   You do not repeat your OIDC, Slack, console or other settings: they are remembered. The dry run lists each step it would take and changes nothing. A rerun completes anything an earlier run left unfinished.

3. What `fort up` does. It copies `fort` and `fortd` to `/opt/fort/releases/<new-version>/bin/` and moves `/opt/fort/current` and the two links in `/usr/local/bin` to them. The old version stays in `/opt/fort/releases/`. A changed `fortd` is restarted. If the new release pins a different OpenShell, the gateway is replaced and restarted too, and **a gateway restart restarts every agent**, so do this in a quiet moment. `fortd` migrates its databases forward when it starts, after taking verified backups of them. Migrations only go forward.

4. Check it worked:

   ```bash
   readlink /opt/fort/current
   sudo fort doctor
   ```

   `readlink` prints `releases/<new-version>`. In `fort doctor`, `D02` shows the new version, the last line says `0 failed`, and the schema line shows the databases at the version the program supports. Then run `fort agent list` with your own sign-in (or `fort --context local agent list`) and check that your agents are `running`.

5. Expect some people to be barred from approving older agents. Fort bars whoever made or pre-approved an agent's last widening from approving that agent's calls. For an agent that existed before the upgrade, Fort works out who that was from the applies it has stored, and where they cannot show whether an apply changed the agent, it keeps that apply's people barred. So after the upgrade, anyone who applied or pre-approved a widening apply since an agent's last widening Fort can prove may be refused with `self_approval` when they approve that agent's calls. To clear it, have someone else make and pre-approve a widening apply that changes the agent: the bar moves to them. Agents created after the upgrade are not affected.

   Local accounts made before the upgrade have no person recorded. Each one cannot approve until root records its person with `sudo fort admin local attest <principal id> --person <email>`, and while such an account is barred for an agent, no local account can approve that agent's calls. See [Local accounts](local-accounts.md).

**There is no way back on the same VM.** Treat a version change as one-way, because you cannot know whether the new release changed the databases' schema. `fortd` migrates the databases forward, and an older `fortd` refuses databases a newer one migrated (exit 78, `SchemaTooNew`). So do **not** run the old release's `fort up` on this VM to go back: its `fortd` will not start, `fort up` stops with its work unfinished, and `fort backup restore` then refuses ("an interrupted `fort up` is pending") until `fort up` finishes, which it cannot.

To return to the old version, use a fresh VM that has **the same private IP address** as the one you are replacing. A restore puts back the archived configuration with the addresses the old VM used, and there is no supported way in this release to restore onto a different address; see [the address a restore needs](#the-address-a-restore-needs). On AWS, Google Cloud or OCI, reserve the private address, or give the same private address to the new VM's network interface, before you start.

1. Stop the old VM (do not delete it yet), so that the new one can take its address.
2. On the new VM, install the **old** release as in sections 1 and 2, with the flags you used the first time.
3. Copy the archive from the backup you took before the change to it and run `sudo fort backup restore <archive>`. It brings back the databases, keys and configuration as they were then: everything the ledger recorded since is gone there, and the ledger records the restore. The restore needs the old release because it refuses an archive from another Fort `major.minor` or OpenShell version.
4. Run `sudo fort doctor`. People and CI keep using the same address.

Keep the old VM's disk until the restored one has been checked.

## If `fort up` stops

- It says which step failed and what to do. Fix the cause and run `sudo fort up` again; completed work is skipped.
- When `fortd` or the gateway does not become ready, `fort up` prints the last lines of their logs. Read them with `sudo journalctl -u fortd -n 100` and `sudo journalctl -u openshell-gateway -n 100`. [Operations](operations.md) has a runbook for each.
- If `fortd` refuses the new `fortd.toml` that `fort up` just wrote, `fort up` keeps the refused file as `/etc/fort/fortd.toml.rejected`, puts the previous one back and starts `fortd` on it once. It says the new settings were not applied and still exits with an error: read the reason in the journal and correct the flags.
- A prerequisite that fails is the machine's, not Fort's. Fix the machine. Use `--override-check <check-id>` only when you are sure.

## Remove the bootstrap account

Once you have signed in as yourself and seen sections 5 to 7 work, switch to your own sign-in (the commands without `--context local`) and remove the bootstrap account, so no long-lived admin credential is left:

```bash
fort identity sa delete bootstrap-admin
```

Its tokens stop working at once, so do this last. Fort refuses to remove the last admin, so do it only once a second admin has signed in. If you are ever locked out, see [If you are locked out](rbac.md#if-you-are-locked-out).

## Stopping Fort

`sudo fort down` stops and disables `fortd` and the gateway and keeps everything. The firewall table stays in place. While Fort is down, governed tool calls are denied and every agent stops. Start it again with `sudo fort up`.

## About AppArmor

Ubuntu 24.04 can restrict unprivileged user namespaces with AppArmor. You do not need to change that setting. Agents run under Docker's default AppArmor profile (`docker-default`) with Landlock as the hard filesystem limit; this was checked on arm64 and x86_64 during development. The `apparmor` prerequisite only reports the setting. A policy with no filesystem section cannot start its program, and Fort's compiler adds the baseline read-only paths for you.

## Next

- [Policy reference](policy-reference.md): every key you can set.
- [Approvals](approvals.md) and [Roles and access](rbac.md): who decides, who can do what.
- [Operations](operations.md): the runbook for when something breaks.
