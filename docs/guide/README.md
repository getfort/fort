# Fort user guide

Fort runs AI agents under rules you write as code. An agent gets only the model providers, tools and network you allow; risky calls wait for a person's approval; everything that happens is written to a ledger you can verify offline. This guide takes you from an empty Ubuntu VM to a governed agent, and explains each part.

## Read in this order

1. [Install Fort on one VM](install.md): `fort up`, signing in, your first agent, backups.
2. [Local accounts](local-accounts.md): sign in without an identity provider, with a username and password that Fort keeps (optional; read it instead of the identity provider steps if you have none).
3. [Connect an agent to its tools](tool-server-onboarding.md): separate the tools from the agent, declare them, and prove the first call.
4. [Policy reference](policy-reference.md): every key of the policy repo, with worked examples.
5. [Approvals](approvals.md): how a person decides, the step-up, two-person approvals.
6. [Roles and access](rbac.md): who may do what.
7. [The ledger](ledger.md): the evidence, and how to verify it.
8. [Agent integration](agent-integration.md): what your agent sees when Fort allows, asks or denies.
9. [Trust you can check](trust.md): agent cards and the escape test.
10. [Threat model](threat-model.md): what Fort protects, and what it does not.
11. [Operations](operations.md): the runbook.
12. [The operator console](console.md): the optional web interface.
13. [Support matrix](support-matrix.md): providers, identity providers, clients, versions.

## For authors of this guide

Tests read these files (`cargo nextest run -p fort-cli -E 'test(docs_)'`), so a few conventions matter:

- A **command** is a line in a fenced block whose info string is exactly `bash`, starting `fort `, `$ fort ` or `sudo fort ` (optionally after `NAME=value` words). A trailing `\` continues the line; the line ends at a `|`, `>`, `&&` or `#` word. Every command must parse with the shipped `fort` command tree. Write `<placeholder>` for values the reader fills in.
- **Output** goes in a fence tagged `text`. It is never parsed.
- A **policy example** is a fence tagged `yaml policy-example` whose first line is `# file: projects/<project>/<kind-dir>/<name>.yaml`. The examples of one guide file are written on top of a copy of [`examples/first-agent`](examples/first-agent) and must compile together.
- The agent card in `trust.md` sits right under the line `<!-- docs:card-example -->` and must equal what `fort explain agent main/helper --from docs/guide/examples/first-agent` prints.
- Commands that ship after v0 (`fort upgrade`, `rollback`, `uninstall`, `logs`, `admin recover`) are not documented, and nothing links an upgrade guide.
- Make no claims about how Fort is licensed or distributed; the owner decides that wording.
