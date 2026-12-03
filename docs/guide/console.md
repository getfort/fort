# The operator console

The console is a web page that `fortd` serves. It does what the `fort` command does, for a person signed in with their company login or a [local account](local-accounts.md): see agents, decide approvals, check and apply policy, read the ledger, stop things. It is **optional**. A fresh `fort up` turns it on, listening on the VM's loopback address only, and refuses to install without your OIDC login unless you pass `--no-console`. Fort works without it: the CLI, the operator MCP server and your policy repository are the whole product.

Three things hold for the console:

- **The browser never holds a credential that works anywhere else.** `fortd` keeps your IdP tokens. Your browser holds only an opaque session cookie that is valid on the console's own address.
- **The console can start an approval but never finish one.** Finishing needs a fresh sign-in at your IdP, which `fortd` starts and completes. A script or an AI assistant driving the page has no way to complete it.
- **It adds no power.** Every action is an existing Fort call, checked against the same roles as the CLI. If your role cannot do something with `fort`, the console cannot either. It hides buttons you cannot use, but the server decides.

The console loads everything from its own address: no fonts, scripts, analytics or error reporting from anywhere else.

## Turn it on

**You will need:** a working install with OIDC set up (`fort up --oidc-issuer ...`, see [Install](install.md)), root on the VM, and permission to register a redirect address at your IdP. Your `fortd` must have been built with the console in it (`cargo xtask console build` before `cargo build`, see [Install](install.md#1-put-fort-on-the-vm)); without it the console page says "console not built".

The console has two ways to run. Pick one.

**A. Through an SSH tunnel (the default, no certificate needed).** The console listens on `127.0.0.1:7451` of the VM and you reach it through a tunnel from your laptop. Plain HTTP is allowed only on a loopback address.

**B. On your network over HTTPS.** The console listens on a private address, with a certificate from your own certificate authority. Fort's own CA is never used for the console, because a browser cannot be set to trust it for one site. A listener that is not loopback and has no certificate is refused at start-up.

1. At your IdP, allow the sign-in client to use the authorization-code grant with PKCE, and register the redirect address `<public_url>/auth/callback` (for the tunnel, `http://127.0.0.1:7451/auth/callback`). `sudo fort doctor` prints the exact address once the console is on.

   If your IdP needs a separate "web application" client for this (Google does), give `--console-oidc-client-id` and `--console-oidc-client-secret-file` in the next step. The secret file holds one line, mode 0600, **owned by the `fort` user** (the daemon runs as `fort` and opens the file itself; a root-owned 0600 file cannot be read), in a directory `fort` can traverse.

2. A fresh install already has the console on with the defaults below, so the tunnel needs nothing more. Use `fort up` to change a setting, or to turn the console on after `--no-console` or on an install made before this default (it stays off until you give `--console`). For the tunnel the defaults are right:

   ```bash
   sudo fort up --console --console-environment-name prod
   ```

   For option B, give your own values. `--console-public-url` must name the port the console listens on; to serve it on 443, put a reverse proxy or a port forward in front and set it to the address people type:

   ```bash
   sudo fort up --console --console-listen 10.0.1.12:7451 \
     --console-public-url https://fort.example.com:7451 \
     --console-tls-cert /etc/fort/console.pem --console-tls-key /etc/fort/console.key \
     --console-environment-name prod
   ```

   Before it changes anything, `fort up` checks the files as `fortd` would open them: each file must be a regular file (not a symlink) owned by `fort`: the certificate with mode exactly 0644, the TLS key with mode exactly 0600, and the client secret file with mode 0600 or tighter. Keep them under `/etc/fort/`: `fortd` runs with `ProtectHome` and `PrivateTmp`, so it cannot see files under `/home`, `/root`, `/run/user` or `/tmp`, and `fort up` refuses a file there. It restarts `fortd` itself. A later plain `fort up` keeps the console as you set it, and a flag replaces one setting. `--no-console` turns the console off and forgets its settings.

   | Flag | What it does | Default |
   |---|---|---|
   | `--console` | Serve the console. | on for a fresh install; an existing install keeps what it had |
   | `--console-listen` | Address and port. It must not be used by another Fort listener. | `127.0.0.1:7451` |
   | `--console-public-url` | The address people type. `https://host[:port]`, or `http://127.0.0.1[:port]` / `http://localhost[:port]` for a loopback listener without TLS. No path. | `http://127.0.0.1:7451` |
   | `--console-tls-cert`, `--console-tls-key` | Your certificate chain and key. Both or neither. Needed when the listener is not loopback. | unset |
   | `--console-environment-name` | The name in the page header, 64 characters at most. | the host name |
   | `--console-oidc-client-id`, `--console-oidc-client-secret-file` | A separate sign-in client, when the issuer's own cannot be used. | the issuer's client |

Three settings have no `fort up` flag in this release: `console.oidc.issuer` (which configured issuer to sign in with, by default the default issuer), `console.session_idle` (sign out after this long without activity, 5 minutes to 2 hours, default `30m`) and `console.session_max` (sign out after this long in all, 1 to 24 hours, default `12h`). Editing them in `/etc/fort/fortd.toml` is config drift: `fort doctor` row D07 fails and the next `fort up` writes the file again without your edit. See [Operations](operations.md#drift).

`fortd` will not start (exit 78) if the console is on and `listen` is not loopback without a certificate, if `public_url` does not match those rules, or if no OIDC issuer is configured.

**Check it worked:**

```bash
sudo fort doctor
```

Row D22 says the console is serving, and names the redirect address. Then, for the tunnel, from your laptop:

```bash
ssh -L 7451:127.0.0.1:7451 <you>@<vm>
```

Open `http://127.0.0.1:7451` in Chrome, Edge or Firefox. Safari does not accept the sign-in cookie over plain HTTP on a loopback address and is told so; use option B, or another browser.

## Signing in

Opening the console redirects you to your IdP's normal sign-in page. When you come back you are signed in as yourself: the same person, with the same roles, as in `fort whoami`. A sign-in is recorded in the ledger. The session ends:

- when you sign out;
- after `session_idle` without activity, or `session_max` in all;
- when your account is disabled, or your IdP session cannot be refreshed;
- when `fortd` restarts. Sessions live only in memory.

Signing out ends the Fort session. It does not sign you out of your IdP.

If the install has [local accounts](local-accounts.md), the sign-in page also takes a username and password that Fort keeps. A person who signs in that way is asked to choose a new password the first time (until then the account can do nothing else), and finds **Change password** and **Sign out** under their name in the sidebar. Changing the password ends every one of their sessions. A local session ends in the same ways as the list above, and also when an administrator resets or disables the account.

## What each page does

| Page | You can |
|---|---|
| **Overview** | See agent counts, pending approvals, the active policy bundle and ledger health. Open a waiting approval. |
| **Agents** | See every agent and its state, live. |
| **Agent** (one agent) | Read its agent card (what it may do), its latest ledger entries and its facts. Restart it (recreate, or in place), stop it, release it. |
| **Approvals** | See waiting and decided approvals, with the exact call, the rule that asked and the hash of the call. Start a decision (below). For a two-person approval it shows "1 of 2", who approved and who must still approve. |
| **Policy** | Check a policy folder or a `.tar` file, see what applying it would change, and apply it. |
| **Ledger** | Query entries by stream, kind, time, agent, approval or reason code, and verify a range on the server. |
| **Tools** | See tool servers and their state, read their logs (and, separately, the retained output of a failed startup), restart one, and see which secrets exist. |
| **Projects** | See projects. |
| **Providers** | See model providers and their state, and delete one. |
| **Access** | See principals, roles, bindings and tokens. Create and change custom roles and bindings, create service accounts, issue and revoke tokens (a new token is shown once and never stored), disable or enable a principal. |
| **System** | See health, the runtime and counters, and run the escape test (the same test as `fort doctor --probe`; needs `system:admin`). See [Trust you can check](trust.md#run-the-escape-test). |

Every page has a **Stop** button at the top right. It asks for a reason. Stopping all agents also asks you to type `stop all`, to guard against a slip. The button stays usable while any other dialog is open. Releasing and restarting work the same way.

### Approvals and the sign-in step

The console is a client like the CLI. To decide, you pick approve or deny, a scope (once, or the rest of this run when the rule allows it) and an optional comment. The console then shows a **code** and opens your IdP's device page in a new tab (or shows the link when a pop-up is blocked). You check that the code on that page matches, and confirm there. Only then does `fortd` record the decision.

**A person with a local account** gets no device page. The console opens Fort's own confirmation page for that one approval instead. The page shows the call as Fort stored it, and you confirm by typing your password again, even though you are signed in. The page works only while you are signed in as the person who asked, is single use, and lasts at most 120 seconds (or until the approval expires); five wrong passwords cancel it. A rule with `step_up: oidc` cannot be confirmed this way: the console then says that the rule needs a company login, and an authorised operator has to change the rule. See [Approvals](approvals.md#with-local-accounts).

Nothing the console sends can complete that step. You cannot approve a call that you caused, and a person who already decided a two-person approval cannot decide it again; the server enforces both. See [Approvals](approvals.md) for the whole flow.

Text that comes from agents (tool arguments, comments, reasons) is shown as plain text, never as formatting or a link.

### Policy: validate, diff, apply

Pick a policy folder in your browser, or a `.tar` file made by `fort policy show --source <file>`. The console checks it, shows the changes and the effect on each agent, and names the bundle it will apply. If someone else applied a different bundle meanwhile, the apply is refused and the diff reloads. An apply that would remove a project asks you to type each project's name first.

You cannot edit policy files in the console. The policy repository stays the only thing people edit ([Policy reference](policy-reference.md)).

## What the console does not do

- **It never shows or accepts secret values.** The Tools and Providers pages show metadata and the exact `fort` command to run, such as `fort tool secret set ...` or `fort provider rotate ...`.
- **It does not export the ledger.** It shows the `fort ledger export` command. Check an export offline on a separate machine ([The ledger](ledger.md)).
- **It cannot link Slack users.** Use `fort identity slack link`.
- **It does not complete approvals.** See above.

## Turn it off

Run `sudo fort up --no-console`. It turns the console off, forgets its settings and restarts `fortd`; a later plain `fort up` keeps it off. Do not edit `[console]` in `fortd.toml` by hand: that is config drift, and the next `fort up` would write the console back on. Nothing else changes: the console has no database and no files of its own.
