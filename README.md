<p align="center"><img src="assets/fort.svg" width="96" alt="Fort: a grey tower with a hooded figure at its gate"></p>

# Fort

**Your agents. Your cloud. Your controls.**

Fort is a home for AI agents that run on their own, inside your company's cloud, under rules you set.

## What Fort does

- **Runs any agent.** Any container image, any framework, six model providers. Agents are declared as code, and Fort keeps them as declared.
- **Checks every tool call.** Warden checks each call against your policy: allow it, deny it, or ask a named person.
- **Keeps people in charge.** An approval needs a fresh sign-in, in the browser or from Slack, and nobody approves their own request. One switch stops an agent, or all of them.
- **Keeps keys away from agents.** Model keys never enter the agent's container.
- **Proves what happened.** Every call, allowed or not, is recorded in a tamper-evident ledger that an auditor can verify offline.
- **Sends nothing to us.** No telemetry; Fort runs entirely in your cloud.

## Status

In development. v0 is not released yet. It installs on one Ubuntu 24.04 machine with `sudo fort up`.

## Quick start

On a fresh Ubuntu 24.04 VM with Docker (x86_64 or arm64). First build `fort` and `fortd` ([Install, step 1](docs/guide/install.md#1-put-fort-on-the-vm)); until `fort up` has linked them, run `target/release/fort` in place of `fort`:

```bash
sudo fort up --oidc-issuer <issuer-url> --oidc-client-id <client-id>
fort login --server <api-addr>:7443
fort --context local role bind admin --oidc default/<your-sub> --scope global
fort --context local project create main --wait
fort --context local provider add anthropic --project main --api-key-file <key-file>
fort init my-fort
# add my-fort/projects/main/agents/<agent>.yaml and tool-servers/<server>.yaml (install guide, section 6)
fort apply --pre-approve my-fort
fort --context local apply my-fort --wait
```

`fort up` installs and starts Fort and leaves a bootstrap sign-in for you under the context `local`. It needs your company login (OIDC) or local accounts (below), because the web console is on by default and the first apply needs a person's sign-in. The next commands sign you in and make you an admin, create a project and register your model provider's key (Fort keeps it outside the agent's sandbox). `fort init` writes a policy repository; add your own agent and its tool server to it. Adding an agent widens what agents may do, so a person must confirm it: `fort apply --pre-approve` has you sign in again, and the bootstrap account then applies the repository once with `fort apply`. The first call that needs a person's approval shows up in `fort approval list`. You pre-approved (or applied) this change, so you cannot decide this agent's approvals: another person with `approvals:decide` in the project must. An install with only one person cannot approve calls for an agent that person deployed, and no setting changes that. The [install guide](docs/guide/install.md) explains every step, including signing in with your company's identity provider.

**No identity provider?** Install with local accounts instead. `fort up` creates the first administrator, with a one-time password file in your home, and you sign in to the console with a username and password that Fort keeps:

```bash
sudo fort up --local-auth
```

The [local accounts guide](docs/guide/local-accounts.md) covers the first sign-in, adding people, recovery and the account scripts use. Local people use the browser; the CLI keeps using a company login or a service-account token.

## Agents need separately running tools

Fort runs each agent in a sandbox. Backend operations belong in tool servers outside
that sandbox, with their backend credentials. The governed path is:

**Agent → Warden and relay → tool-server container → customer backend.**

Declare your tool-server image and the agent's tool access in the policy repo.
`fort apply` deploys and maintains the tool containers on the same Fort VM. Configure
your agent's MCP client to use Fort's injected tool URL, then verify an allowed call
all the way to the backend before calling onboarding complete.

Start with the [agent and tool-server onboarding guide](docs/guide/tool-server-onboarding.md).
It covers separating tools embedded in an agent, credentials, declarations, apply,
health checks and the first successful tool call.

## Where to go next

- The [user guide](docs/guide/README.md) walks through installing, writing policy, approvals, roles, the ledger and operations.
- The [agent and tool-server onboarding guide](docs/guide/tool-server-onboarding.md) is the way to get a real agent and its tools working.

## Repository

| Path | What it holds |
|---|---|
| `bins/fortd`, `bins/fort` | The Fort daemon and the `fort` CLI |
| `crates/` | Fort's components; `fort-warden-*` is Warden, the part that decides |
| `console/` | The operator console |
| `docs/` | Product spec, architecture, contracts, design docs and build plan |
| `examples/` | Example agents and policies |

## Licence

Fort is source-available. Anyone may use and change it for free for noncommercial purposes under the [PolyForm Noncommercial License 1.0.0](LICENSE), and anyone, including a company, may evaluate it for less than 32 consecutive days under the [PolyForm Free Trial License 1.0.0](LICENSE-TRIAL); charities, schools, public research bodies, public safety or health organisations, environmental organisations and government use it free as well; any other use with a commercial purpose needs a [commercial licence](COMMERCIAL-LICENSE.md). Fort is not open source.

## Building

Rust 1.95.0 (pinned in `rust-toolchain.toml`).

```bash
cargo xtask check
cargo nextest run
```

Everyone working in this repo, people and coding agents, starts with [AGENTS.md](AGENTS.md).
