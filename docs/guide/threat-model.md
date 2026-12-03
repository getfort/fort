# Threat model

This page says what Fort protects, from whom, and just as plainly, what it does not. It is a summary for the platform engineer or security reviewer who decides whether Fort fits. The full analysis, with every threat and the contract that covers it, is in the repository's design documents.

You do not need the architecture document to follow it.

## The one rule

Fort assumes the agent is compromised. It may be prompt-injected, malicious or just buggy, and it controls every byte its container sends. The job is that such an agent can still do only what the applied policy allows, that anything that needs a person gets a real person, and that the record of what happened shows if someone changes it.

## What Fort protects

| What | What "protected" means here |
|---|---|
| Authority to act on your systems | An agent never holds the credentials for your backends. They live in tool servers, and an agent reaches a tool only through the gate. |
| Model provider keys | The key never enters the sandbox. The agent holds a placeholder that works only for the declared host and program. |
| Policy decisions | One compiled policy is what the gate enforces and what the agent card shows. |
| Approvals | A person decides, once, for exactly that call, after a fresh sign-in the agent cannot perform. |
| The stop switch | When you stop an agent, it stays stopped. |
| The evidence | The ledger is chained and signed, so changes show up when it is verified off the machine. |
| Project separation | Project permissions and tool servers stay inside their project. |

## Who Fort assumes may attack

| Who | What Fort assumes they can do |
|---|---|
| A compromised agent | Run any code in its container and send any bytes on any connection that is allowed. |
| Poisoned content | Text in a log, ticket, web page or tool result that steers the agent. |
| A malicious tool-server image | Run code with that tool server's own credentials. |
| A malicious insider with a Fort role | Try to widen policy or approve their own work. |
| A prompt-injected operator assistant | Use an operator's own credentials through the operator MCP server. |
| An approver's account taken over | Control an approver's Slack or identity-provider session. |
| A stolen token | Use a copied access token from a CI log or a laptop. |
| A local user on the VM | A shell without root and outside the `docker` group. |
| A network attacker | Reach the VM's private address, without breaking TLS. |
| A supply-chain attacker | Tamper with a library, an image or a release. |
| Another project's operator | Legitimate access to one project, trying for another. |

Someone with root on the VM, or in the `docker` group, or with your cloud account, is outside what Fort can defend against. The limits below say so.

## Trust boundaries

```text
agent sandbox ──▶ OpenShell proxy ──▶ Fort gate ──▶ relay ──▶ tool server ──▶ your backend
 (untrusted)       (default deny)     (decides)     (checks)   (holds creds)
```

- **Sandbox to OpenShell.** Every connection the agent opens goes through OpenShell's proxy, which denies by default, per program and per host and path, and swaps in credentials.
- **OpenShell to Fort.** Tool calls are sent to the gate, which allows, asks or denies. Fort and OpenShell talk over authenticated channels on the VM.
- **Gate to relay to tool.** The gate stamps each allowed call with a short-lived proof the relay checks. Nothing reaches a tool server without one, and each proof works once.
- **Operators to Fort.** Your people and scripts use the API with TLS pinned on first login, a sign-in and a role check on every call.
- **Slack to Fort.** Fort opens the connection to Slack. Every button Fort sends carries a signature Fort checks, and the Slack user must be linked to a Fort person.

## How the main attacks fail

These are the walkthroughs reviewers ask for.

**A prompt-injected agent tries to delete production.** A log line says to run a delete command. The image has no such program, the sandbox allows no direct route to the backend, and no credential is in the sandbox. The one route is a tool call. If the tool server declares no delete tool, the sandbox refuses the call outright; if it did declare one, the gate would still deny or ask. The refusal is in the ledger.

**An agent tries to approve its own request.** It cannot reach the API. Even an operator's assistant can only begin a decision. Finishing needs a person at the identity provider or on a Slack button. The person who applied the agent's bundle, or pre-approved it, cannot approve that agent's requests.

**A local user on the VM tries to reach the gate or the relay.** They can open a connection to a few local ports, but without the right credential or proof they get nothing. They cannot read Fort's keys.

**An approver's laptop leaks a token.** The token can read and can begin a decision, but it cannot finish one. If it can change policy, the change is visible in the ledger, and the thief still cannot approve the agent's asks. Revoke the token and review recent applies.

## When a part fails

Fort fails closed. No setting turns a Fort error into an allow.

| What fails | What a governed tool call does |
|---|---|
| The gate hits an error | Denied with an `arc_fail_` code. |
| Fort cannot record the decision (queue full, low disk) | Denied. |
| The Fort daemon is down | Calls fail until it is back. The sandbox keeps running. |
| A tool server is unhealthy | The relay returns a 503. |
| The identity provider is down | New browser sign-ins fail; tokens still work, and the Slack approval path still works. |
| Slack is down | The browser approval path still works. |
| OpenShell restarts | Every agent restarts, and calls fail for a short gap. |
| Docker restarts | Every agent restarts and Fort restarts with it. |

Model calls do not pass through Fort, so they keep working while Fort is down, within the sandbox's own rules.

## What Fort does not protect against

These are the limits. They are listed so that nobody finds them by surprise.

1. **Root on the VM, the `docker` group, the cloud account.** Anyone with these controls Fort, OpenShell, every key and every container. The service users are root-equivalent through Docker.
2. **Bugs in OpenShell's isolation.** A sandbox escape, a proxy bypass or a credential-broker bug defeats the controls built on it. Fort pins the OpenShell version, tests against it and tracks upstream. It does not reimplement isolation.
3. **What an allowed action can do.** An allowed tool with allowed arguments can still do harm: reading logs that contain secrets, or a restart at the wrong moment. The quality of the policy is up to you.
4. **The LLM provider as a channel.** Prompts and tool results that the agent sends to its provider leave your environment. Data can leak through prompts to an allowed provider. Scanning and masking of prompts are not in v0.
5. **Abuse of an injected provider key** on the allowed provider host. The key can call any API there, and spend without limit. Use keys with least privilege and a spend cap.
6. **Tool servers are trusted.** A malicious or compromised tool-server image holds its credentials and, in v0, has unrestricted network access. It can also lie to the agent.
7. **Undeclared backends.** Fort checks the backends your policy declares. A backend reachable under another name, or through a third-party service the agent may call, such as a CI system or a webhook relay, is not detected.
8. **Humans.** An approver can approve something bad, two people can collude, and on the Slack path an approver's Slack session is enough. For a [local account](local-accounts.md), the confirmation is the person typing their password again: it is not a second factor and does not resist phishing, so anyone who controls the person's browser or password manager and knows the password can decide as that person. Root can reset any local account, and a quorum counts distinct accounts, not distinct people. Two-person approvals protect only the rules that set `ask.quorum`: the install-wide minimum is 1 in this release and cannot be raised with `fort up`. They do not require the two people to come from different teams.
9. **Stolen operator credentials.** Someone who holds an operator's credentials can change policy. Fort detects that in the ledger; it does not prevent it.
10. **Ledger integrity against the host.** The ledger is tamper-evident to anyone without the ledger key. Whoever controls the host holds the key. Only checkpoints you copy off the host prove history; see [The ledger](ledger.md).
11. **Completeness of runtime events.** The ledger holds what OpenShell emits and no more. It has no per-access file denials, no record of child processes started, and no file events.
12. **Hard multi-tenancy.** Projects separate permissions, not kernels. Hostile tenants should not share a VM.
13. **Availability.** Failing closed means that an outage of the daemon, the disk or the ledger stops governed work.
14. **Stdio/in-container tools.** Anything the agent runs inside its own container is invisible to Fort. It is limited only by the sandbox's network rules and by the absence of credentials.

## What Fort sends over the network

Fort sends no telemetry. It makes no update checks. OpenShell's own telemetry is switched off at install, and Fort turns off vendor telemetry for Claude Code agents. Once Fort is installed, no component contacts a destination you did not configure, and the only destinations it may contact are these. The install itself has one more, in the last row.

| Destination | Why | Only if |
|---|---|---|
| Your OIDC issuer | To discover its settings and signing keys, and to run the sign-in and approval step-up. | You configure OIDC. |
| Slack | To keep an outbound connection for approval cards and buttons. | You configure Slack. |
| Image registries | To pull the images you name, by digest: agents, tool servers, and the images Fort needs. | You deploy images from them. |
| The model provider hosts you declare | The agents call them, through the sandbox proxy, with their placeholder key. Fort does not call them. | An agent declares the provider. |
| AWS STS | The OpenShell gateway refreshes short-lived credentials for a Bedrock provider. | You register a `bedrock` provider that assumes a role. |
| The Google OAuth token endpoint | The gateway refreshes access tokens for a Vertex provider. | You register a `vertex` provider. |
| `github.com` (the pinned OpenShell release) | `fort up` downloads the OpenShell gateway at one fixed address, `https://github.com/ai-openshell/openshell/releases/download/v0.1.9/…`, and checks it against a hash built into the program. | You run `fort up` without `--openshell-tarball`. |

Your policy may also name hosts: the backends your tool servers reach and any explicit egress you grant an agent. Those are yours, and they are not Fort's.

The contract behind this is that the configured destinations are the OIDC issuer, Slack, image registries, the declared model provider hosts, and the provider-refresh endpoints the gateway calls (AWS STS and the Google OAuth token endpoint). A release test runs an install behind a firewall that allows only those; any other connection fails the test. A default install also reaches `github.com`, as the last row says; an install with `--openshell-tarball` does not.

### Check it yourself

Installing needs downloads that are not in the table (the OpenShell release and the images), so check the install and the running system separately. Download the OpenShell tarball and the images first, on a machine that may reach them, and install from the files:

```bash
sudo fort up --openshell-tarball <tarball> --images-dir <images-dir> \
  --oidc-issuer <issuer-url> --oidc-client-id <client-id>
```

The OIDC flags are needed: a fresh install turns the console on, and `fort up` refuses to install without a company login unless you pass `--no-console`. This check also needs the login, because applying your first agent needs a person to sign in (see [Install](install.md#6-your-first-agent)), so finish that configuration before you start.

Then put the VM behind an egress allow-list that names only the destinations you use from the table (your OIDC issuer is one of them), and work through [Install](install.md) sections 3 to 7: sign in, add a provider, have a person pre-approve and apply a policy with a running agent, and have a second person approve a call (see [Approvals](approvals.md#who-may-decide)). Nothing should fail because of what you did not allow. A log of blocked connections that stays empty of unknown hosts is the evidence.

## Related

- [Trust you can check](trust.md): the agent card and the escape test.
- [The ledger](ledger.md): what is recorded, and how to verify it off the machine.
- [Approvals](approvals.md): what makes an approval a person's decision.
- [Operations](operations.md): the runbook for failures.
