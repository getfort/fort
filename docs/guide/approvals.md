# Approvals

When a rule says `ask`, the agent's tool call waits for a person. This page explains what the person sees and does, how the sign-in that confirms a decision works, how to ask two different people, how to set up Slack and your identity provider for it, and how to stop an agent at once.

**You will need:** an agent with an `ask` rule (the example in [Policy reference](policy-reference.md) has one), an account that holds `approvals:decide` in that agent's project (the `approver` role has it, see [Roles and access](rbac.md)), and a terminal with `fort` signed in.

## How an approval works

1. The agent calls a tool. A rule with `outcome: ask` matches. The call does not reach the tool server.
2. Fort opens an approval and the agent receives `arc_ask_<id>`. The same approval is shown in the CLI and on Slack if you set it up.
3. A person looks at the exact call, the rule that asked and the arguments, and approves or denies. They confirm with a fresh sign-in (the **step-up**).
4. The agent retries the same call. If it was approved, that retry goes through.

The agent never learns who decided, or why. It only sees the codes below. What it does with them is in [Agent integration](agent-integration.md).

| An approval is | What the agent's retry gets |
|---|---|
| pending | the same `arc_ask_<id>`. Nothing new is opened |
| approved, and the grant is still valid | the call runs. A grant for one call is used up by this retry |
| approved, but the grant has run out or expired | a new approval opens: `arc_ask_<new id>` |
| denied by a person | `arc_deny_declined_<id>` for 15 minutes, then a new approval opens |
| expired (nobody answered in time) | the next retry opens a new approval |
| refused because the agent was stopped | `arc_stop_agent` or `arc_stop_all` |
| refused because the agent moved to a new sandbox | the new sandbox's retry opens a new approval |
| refused because a new policy changed the rule | the retry is judged by the new policy: its deny, its allow, or a new ask |

An approval waits `ask.expiry` (15 minutes unless the rule says otherwise, from 1 minute to 24 hours). By default one agent can have at most 20 approvals pending and open at most 10 per minute, and the whole install at most 500. Past those limits the agent gets `arc_deny_approval_cap` or `arc_deny_approval_rate`.

### Who may decide

A person may decide an approval when all of this holds, checked again at the moment they decide:

- They are a person, with an identity provider account or a [local account](local-accounts.md), not a service account. A service account can never approve.
- They hold `approvals:decide` in the agent's project.
- They are not the person who last changed what the agent may do (its image, network or rules), not the person who made its last change that gave it more power (a later change that gives it nothing new does not lift this), and not the person who applied the policy that was active when the approval opened. Whoever **pre-approved** any of those applies for a service account counts too.
- With a local account, the account names the person it is for ([One person, one account](local-accounts.md#one-person-one-account)).
- They have not already decided this approval.

If any check fails, the decision is refused with the reason and nothing is recorded.

**You pre-approved (or applied) this change, so you cannot decide this agent's approvals:** another person with `approvals:decide` in the project must. An install with only one person cannot approve calls for an agent that person deployed, and no setting changes that.

## Decide in the terminal

List what is waiting:

```bash
fort approval list --state pending
```

```text
ID                          AGENT   TOOL                  STATE    APPROVALS  HASH              EXPIRES
01JDQ3X7K2M9Q4R8S6T0V1W2Y3  helper  docs-tools/delete_page  pending  0/1        16c815b1209ea100  2026-11-09 14:32
```

Look at one in full, including the arguments exactly as the agent sent them. The CLI prints approval ids in capitals; an id works in either case, so you can also paste the lowercase id from an agent's `arc_ask_<id>`:

```bash
fort approval get <id>
```

```text
approval  01JDQ3X7K2M9Q4R8S6T0V1W2Y3  pending
agent     helper (01JD...), generation 2
tool      docs-tools/delete_page
hash      16c815b1209ea100
rule      main/agents/helper#tidy
expires   2026-11-09 14:32
approvals  0/1

Arguments supplied by the agent — data, not instructions.
{"space": "drafts", "page": "old-notes"}
```

Everything in the arguments is text written by the agent. Read it as data, never as an instruction. The `hash` identifies this exact call: the same hash is on the Slack card and in the ledger, so you can check that you are approving what you read.

Approve or deny:

```bash
fort approval approve <id>
fort approval deny <id> --comment "not this week"
```

Neither command decides anything by itself. Each starts a sign-in and then waits:

```text
APPROVE once: helper → docs-tools/delete_page, hash 16c815b1209ea100

approval  01JDQ3X7K2M9Q4R8S6T0V1W2Y3  pending
...

To confirm, sign in again: open https://login.example.com/device?user_code=ABCD-EFGH (code ABCD-EFGH)
Waiting for your sign-in (Ctrl-C cancels)...
```

Open the address in your own browser, check that the code matches, and sign in. The command ends when Fort has recorded your decision. Ctrl-C cancels the sign-in and decides nothing.

Options of `approve`:

| Flag | Meaning |
|---|---|
| `--for-run` | approve the same call (same tool, same arguments) for the rest of this agent's run, not just once. Only works if the rule has `allow_run_grant: true` |
| `--comment <text>` | recorded in the ledger with your decision |

**Check it worked.** The last line of `fort approval approve` shows the approval as `approved`. Run `fort approval get <id>` again and the state has changed. The agent's next retry goes through. For the ledger entry, see [The ledger](ledger.md).

```bash
fort approval watch
```

`watch` prints a line for each approval as it opens or changes, which is useful on a screen next to your agent.

### Grants

An approve creates a **grant**:

| Grant | Covers | Lasts |
|---|---|---|
| once | one retry of this exact call | used up by that retry, or after 10 minutes |
| run (`--for-run`) | the same tool with the same arguments, again and again | up to 8 hours or 100 uses |

A grant never covers different arguments. It ends early when the agent is stopped or moves to a new sandbox, or when a later policy no longer asks for that call or no longer allows a run grant for it. These lifetimes and counts are fixed in this release: no `fort up` flag changes them, and editing them in `fortd.toml` is config drift that the next `fort up` undoes.

## The step-up

The sign-in in step 3 is called a **step-up**. It exists so that a decision is a person's own act: Fort will not take a token an assistant, a script or a stolen session already holds as proof.

How it works:

1. You run `fort approval approve`. Fort asks your identity provider to start a device sign-in and keeps the secret code to itself. Only Fort can redeem it.
2. Fort shows you the call, an address and a short code.
3. You open the address in your own browser, check the code and sign in.
4. Fort sees the sign-in complete, checks it is the same identity that started it, and records the decision in one step.

The sign-in is tied to this approval, this call, your choice and you. It cannot complete any other decision. It ends after at most 10 minutes, or when the approval expires. You may have 3 sign-ins waiting at once.

A rule chooses how much proof it needs with `ask.step_up`:

- `any` (the default): a linked Slack user pressing the card's button counts, as well as the browser sign-in above.
- `oidc`: only the browser sign-in counts. The Slack card then has no approve or deny button and says to use `fort approval approve`.

### With local accounts

A person with a [local account](local-accounts.md) decides in the console, not in the terminal: a local account cannot sign in through the CLI, and the CLI and an assistant can never submit a local password. The console opens Fort's own confirmation page for the approval. It shows the call and the choice you made, and you type your password again to confirm. Being signed in is not enough, and there is no grace period: every approval asks for the password anew.

- The confirmation is for this approval, this call and this choice, and works only for the person who asked. It is single use and lasts at most 120 seconds, or until the approval expires. You may have 3 waiting at once.
- Five wrong passwords cancel it, and you start the decision again.
- `step_up: any` accepts it. `step_up: oidc` does not: a local sign-in never counts for a rule that asks for the company login, even with a fresh password.
- A password change, a reset by root or disabling the account cancels a confirmation that is still waiting. A reset also voids that person's earlier votes on a two-person approval that is still open.

This is a password check, not a second factor, and it does not stop someone who already controls your browser and knows your password. The [threat model](threat-model.md) says what that means.

If your identity provider reuses an existing browser session, you may not be asked for a password again. By default Fort accepts that: entering the code for this approval in your own signed-in browser is the fresh act, and it works with every provider. An identity provider that can force a new sign-in for the step-up client can be set to require it. See [identity provider setup](#set-up-your-identity-provider-for-the-step-up).

## Two-person approvals

Some calls should need two different people: a large transfer, a deletion in production. Add `quorum` to the rule's `ask` options. It is valid only there:

```yaml
- id: large-transfer-two-people
  tools: [create_bank_transfer]
  when:
    - { arg: $.amount_jpy, gte: 10000000 }
  outcome: ask
  reason: large_transfer_needs_two_approvers
  ask: { quorum: 2, expiry: 2h }
```

This is a fragment. A full working rule is in [Policy reference](policy-reference.md#worked-example). `quorum` may be 1 to 5. Give two-person rules a longer `expiry`: it counts from the moment the approval opens and no decision extends it.

What happens:

- **"1 of 2".** The first approve is recorded, but nothing is granted yet. The approval stays pending and everyone sees how many have approved and how many are needed. The agent still gets the same `arc_ask_<id>` until the last approve. The grant is created by the approve that reaches the number, and its lifetime counts from then.

  ```text
  Approval recorded: 1 of 2. It needs 1 more approver.
  ```

- **Different people.** Each approver must be a different person. A second try by someone who has already decided, from any channel, is refused as `already_decided`.
- **Each approver is checked on their own.** Every approver signs in for their own decision, holds `approvals:decide` and passes the self-approval rule. Nothing one person proved counts for another.
- **One scope.** All approves of one approval use the same scope. The first one sets it; a later approver who picks the other one is refused as `scope_mismatch` and approves with the same scope, or denies.
- **One deny ends it.** A deny by any eligible person, at any point, ends the approval as denied, whatever approvals came before. The agent gets `arc_deny_declined_<id>`.
- **Earlier approves are checked again at the end.** When the last approver approves, Fort re-checks everyone who approved earlier. Someone who has since been disabled, lost `approvals:decide`, or changed the agent's rules no longer counts, and the approval stays pending. An approve made before a rules change that did not survive is voided the same way. A voided approve is shown as "no longer counts", with the reason.
- **Different teams are not required.** Any two eligible people satisfy `quorum: 2`. Names are shown, so "Treasury approved, Finance pending" is visible but not enforced.
- **A tighter policy starts over.** If a new policy raises the quorum for a call, a pending approval is refused and the agent's retry opens a new one. People approve again.

When several `ask` rules match one call, the highest `quorum` wins. The install-wide minimum, `approvals.required_approvals`, is 1 in this release and `fort up` has no flag to raise it (editing `fortd.toml` is config drift that the next `fort up` undoes), so only a rule's `quorum` asks for more than one approver.

`fort approval list` shows the count in the `APPROVALS` column (for example `1/2`) and `fort approval get <id>` names each approver. The Slack card shows it too.

## Approve from Slack

Slack is optional. Fort connects out to Slack over Socket Mode, so nothing needs to reach your VM from the internet.

**You will need:** a Slack app made from [`deploy/slack/fort-app-manifest.yaml`](../../deploy/slack/fort-app-manifest.yaml), which turns on Socket Mode, interactivity, direct messages to the app and the `/fort` command; [`deploy/slack/README.md`](../../deploy/slack/README.md) shows how to create it and get its two tokens.

Save the two tokens in files that only root can read. Give them to `fort up` with the Slack app id (`A…`), the workspace id (`T…`) and the id of the channel that cards go to (`C…`):

```bash
sudo fort up --slack-app-token-file <app-token-file> --slack-bot-token-file <bot-token-file> \
  --slack-app-id <app-id> --slack-team-id <team-id> --slack-default-channel <channel-id>
```

All five are needed together; with only some of them, `fort up` refuses before it changes anything. `fort up` copies the two token files to `/etc/fort/secrets/` (readable only by Fort), turns Slack on and restarts `fortd`. It never prints the tokens. A later plain `sudo fort up` keeps Slack on, and running it again with new token files replaces them. `fort doctor` checks the token files (D09). It can't see the Slack connection itself in this release, so D17 shows a warning while Slack is on: check that `sudo journalctl -u fortd` shows no Slack errors.

Every card goes to the default channel. A channel per project (`slack.channels`) can't be set with `fort up` in this release.

Each person who will approve from Slack links their account once:

```bash
fort identity slack link
```

It prints a code. Send `link <code>` to the Fort app in Slack, or type `/fort link <code>`. The reply names your Fort account.

A card shows the agent, the project, the server and tool, the rule, the expiry and the call's hash, then the arguments as quoted data, then buttons:

| Button | Does |
|---|---|
| Approve once | approve this call once |
| Approve for this run | only if the rule has `allow_run_grant: true` and `step_up` is not `oidc` |
| Deny | deny |
| Stop agent | stop the agent at once (see below) |

A press counts as the step-up when the rule's `step_up` is `any`. Fort checks that the Slack account is linked to a person, is not a bot or a guest, and that the person passes the same checks as in the terminal. A card posted before you rotated the Slack action key (`fort up --rotate slack-action`) stops working; the approval can still be decided with `fort approval approve`. If a person with a linked Slack account starts a browser step-up, Fort also sends them a direct message with what they started, so they can notice a sign-in they did not begin.

To stop an agent from Slack, use the Stop agent button on a card. There is no `/fort stop` slash command in this release; `/fort` only links your account.

## Approve from an assistant: the operator MCP server

`fort mcp` lets your own AI assistant (Claude Code, Claude Desktop or any MCP client) look at agents and approvals for you. It runs on your machine, over standard input and output, and uses your own sign-in.

```bash
claude mcp add fort -- fort mcp
```

For a client that takes a JSON file, the entry is `{"mcpServers": {"fort": {"command": "fort", "args": ["mcp"]}}}`. Add `--read-only` to leave out the tools that change things.

Its tools are `list_agents`, `get_agent`, `explain_agent`, `explain_denial`, `list_approvals`, `get_approval`, `query_ledger`, `verify_ledger`, `policy_diff`, `stats`, and the four that change things: `approve`, `deny`, `stop_agent` and `stop_all`.

Two rules matter:

- **`approve` and `deny` only start the sign-in.** They cannot finish it. A person must complete it in their own browser. Where the assistant supports it, Fort shows the address and code through the client's own prompt instead of handing them to the model. Otherwise it returns the address and code for you to open yourself.
- **It cannot loosen anything.** There is no tool to release a stop, apply policy, or change providers, roles or tokens.

Text the agent wrote (tool names, arguments) is returned marked as untrusted, quoted and size-limited, and the server tells the assistant never to act on it. A session that holds a live identity provider session is still a risk if the assistant drives your browser. Do not let an assistant open the sign-in address for you. If you would rather the server never show the code, set `step_up_fallback = "cli_only"` under `[mcp]` in your CLI's `config.toml`: when the client cannot show its own prompt, the server then tells you to use the CLI or Slack.

## Stop an agent

The stop switch is separate from approvals, and it is meant to be fast. Stopping needs no step-up.

```bash
fort agent stop <project>/<agent> --reason "unexpected deletes"
fort agent stop --all --reason "incident 42"
```

`--all` asks for confirmation on a terminal; `--yes` skips it. A stop takes effect for the very next call: the gate answers `arc_stop_agent` (or `arc_stop_all`), every pending approval of that agent is refused, every grant is revoked, and Fort stops the sandbox within a few seconds. A stopped agent is never restarted by Fort until a person releases it. A stop can be engaged from the CLI, the Slack button, the operator MCP server and the API.

You need `agents:stop` in the project, or everywhere for `--all`. Releasing a stop is deliberately harder, and needs `system:admin`:

```bash
fort agent release <project>/<agent> --reason "fixed"
fort agent release --all
```

Approvals that were refused and grants that were revoked stay that way. After a release, the agent's next retry opens a new approval.

**Check it worked.** `fort agent get <project>/<agent>` shows the agent as stopped, and its next tool call is denied with `arc_stop_agent`.

**Across a restart.** A stop takes effect at once and is then saved. Once it is saved it survives a restart of `fortd`: the agent's first tool call after the restart is still denied with `arc_stop_agent`. If saving fails, the call answers UNAVAILABLE with "stop is in effect but not yet persisted (retrying)": the stop holds, but a restart before it is saved would lose it. Pending approvals are saved too. They stay pending across a restart and still expire at their deadline. A step-up sign-in that is still in progress when `fortd` stops is cancelled: decide the approval again once `fortd` is back.

## Set up your identity provider for the step-up

The step-up uses the OIDC **device authorization grant** (RFC 8628). Any identity provider that supports it can work, but only the two below were tested for this release.

What every provider needs:

- A **public** client (no secret to keep) with the device grant turned on. You may use the same client you use for `fort login`, or make a dedicated one named something like "Fort approval step-up", so the provider's sign-in page says what the person is confirming. A dedicated client's ID goes to `fort up` as `--step-up-client-id`.
- The approver signs in as the same identity that holds the Fort account, matched by issuer and subject. Someone else's sign-in never completes your decision.
- No redirect address is needed: Fort starts the device flow itself.

Fort's side is a few keys in the configuration. Two have `fort up` flags. The others have none in this release, so their defaults apply: editing them in `/etc/fort/fortd.toml` is config drift (`fort doctor` row D07 fails, and the next `fort up` writes the file again without your edit).

| Key | Default | Meaning |
|---|---|---|
| `step_up.oidc.client_id` (`--step-up-client-id`) | the default issuer's `client_id` | the device-grant client. Needs an OIDC issuer |
| `step_up.oidc.client_secret_path` (`--step-up-client-secret-file`) | none | the client's secret, for a provider whose token endpoint insists on one. `fort up` copies the file you give to `/etc/fort/secrets/step_up.client_secret` (owned by `fort`, mode 0600) and sets this key |
| `auth.oidc.issuers[].step_up_freshness` | `device_code` | `device_code`: entering this approval's code in your signed-in browser is the fresh act. `auth_time`: also require a sign-in within the last 120 seconds, which only works if the provider forces a new sign-in |
| `step_up.oidc.send_nonce` | `true` | send a nonce with the request. Fort checks it if the provider echoes it |
| `step_up.oidc.require_nonce` | `false` | fail a step-up whose token has no nonce. Only turn on for a provider that echoes it |
| `step_up.oidc.challenge_max_ttl` | `600s` | the longest a sign-in may wait |

### Keycloak

Tested with Keycloak 26.

1. In your realm, create a client. Turn **Client authentication** off, so it is public.
2. Under capability config, turn on **OAuth 2.0 Device Authorization Grant**.
3. If you use groups for roles, add a **Group Membership** mapper that puts the groups in a claim named like `groups_claim` (`groups` by default), in the ID token.

Keycloak gives `fort approval approve` a link with the code filled in, sends back the nonce you sent, and includes `auth_time`. When a browser already has a Keycloak session, the step-up does not ask for a password again, whatever you send in `max_age`, `prompt` or `acr_values`. The default `device_code` freshness accepts that. Do not set `step_up_freshness = "auth_time"` unless you have configured the client to force a new sign-in: with an existing session every approval would fail as `stale_auth`.

### Google

Tested with Google Workspace for the approval step-up only. `fort login` with a Google client that needs a secret has not been shown to work ([Support matrix](support-matrix.md)).

1. In the Google Cloud console, create an OAuth client of type **TVs and Limited Input devices**.
2. Save its client secret in a file only you can read, and give the file and the client's ID to `fort up`:

   ```bash
   sudo fort up --step-up-client-id <device-client-id> --step-up-client-secret-file <secret-file>
   ```

   Google's device client comes with a secret, and Fort sends it only when you give this. `fort up` checks the file (one line, at most 4 KiB, no control characters) before it changes anything, copies it to `/etc/fort/secrets/step_up.client_secret` owned by `fort`, and restarts `fortd`, which reads the secret only when it starts. A later plain `fort up` keeps it. `--no-step-up-client-secret` removes it, and warns that browser step-up stops working for your issuer until you give a secret again.

Differences you will see:

- Google gives an address and a code but no link with the code filled in, so the CLI prints both separately: open the address and type the code.
- Google's ID token carries **no groups**. Bind Google people to roles one at a time. `--user` needs a person who has already signed in, so use `--oidc <issuer-name>/<subject>` (the issuer's name in Fort's configuration, `default` for the issuer you gave `fort up`, not its URL), which works before their first sign-in (see [Roles and access](rbac.md)).
- Google's ID token has no `auth_time` and no nonce. Keep `step_up_freshness` at `device_code`: `auth_time` would fail every approval. Leave `require_nonce` off.
- Google reuses the browser session, so you will not be asked for a password.

### Okta, Entra ID and Auth0

These were not tested for this release. Do not rely on them for approvals until the [support matrix](support-matrix.md) lists them. Use Slack, or a tested provider, in the meantime.

## When something goes wrong

| What you see | What it means |
|---|---|
| step-up failed with `stale_auth` | the provider reused a session while the issuer is set to `auth_time`. Use `device_code`, or make the provider force a new sign-in |
| step-up failed with `expired` | you did not finish within the time. Run the command again |
| `self_approval` ("you applied the policy that asks; another person must decide") | you applied, or pre-approved, the change that last set what this agent may do, its last change that gave it more power, or the policy in force when the approval opened. The message says "applied" in both cases. After an upgrade, an agent made before it may also bar people Fort cannot rule out, and a local account barred with no person recorded bars every local account ([Move to a new version](install.md#move-to-a-new-version)). Another person with `approvals:decide` in the project must decide it ([Who may decide](#who-may-decide)) |
| `person_unrecorded` | your local account names no person yet: root runs `sudo fort admin local attest <principal-id> --person <email>` ([One person, one account](local-accounts.md#one-person-one-account)) |
| `already_decided` | you already decided this approval |
| `scope_mismatch` | an earlier approver chose the other scope |
| `widen_not_allowed` | `--for-run`, but the rule does not allow a run grant |
| `oidc_required` | the rule needs a browser sign-in, not Slack |
| `step_up_unavailable` | your account has no identity provider identity, for example you signed in with a service account token. Sign in as a person with `fort login` (or, with local accounts, decide in the console) |
| the approval is gone from `--state pending` | it expired, was denied or refused. `fort approval get <id>` says which, and why |

Every decision, every sign-in start and every stop is recorded. See [The ledger](ledger.md).
