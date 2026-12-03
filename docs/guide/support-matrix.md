# Support matrix

What Fort works with, and what has and has not been checked. "Checked" means someone ran it against the real service during development. Where a row says "not checked", the feature is built and tested against fakes, but nobody has run it against the real service yet. Treat those rows as unproven in your environment and try them in a test project first.

## Platform

| Part | Supported | Notes |
|---|---|---|
| Operating system | Ubuntu 24.04 LTS | x86_64 and arm64 (aarch64). Checked on both. |
| Number of VMs | One | No cluster, no Kubernetes, no high availability. |
| Kernel | 6.2 or later | Landlock must be on. Ubuntu 24.04's own 6.8 kernel and the cloud HWE kernels both work. |
| init | systemd 255 or later | Fort installs three systemd units. |
| Docker | Engine 28.0 or later | cgroup v2 and the `overlay2` storage driver. The packages are held by `fort up`. |
| glibc | 2.28 or later | Ubuntu 24.04 ships 2.39. |
| Firewall | nftables | Fort adds its own table. `--firewall none` turns it off. |
| Your own machine | The `fort` command from the same release | The VM is Linux only; `fort` talks to it over the network. |
| Time | Synchronised | chrony is preferred. systemd-timesyncd works but steps the clock, and `fort doctor` warns. |

Not supported in this release: macOS, other Linux distributions or versions, rootless Docker, Podman, Kubernetes and Helm, attaching Fort to an OpenShell gateway you already run, OpenShell's VM driver, keys held in a cloud key service, and encrypted backup archives (protect the archive yourself).

## Pinned versions

Each Fort release is built against one exact OpenShell release. `fort up` installs only that pair, and checks every download against a hash built into the program.

| Part | Version |
|---|---|
| OpenShell | 0.1.9 (commit `ce58cf8`) |
| OpenShell gateway, supervisor and sandbox images | Pinned by digest in the release. `fort up` pulls them by digest, never by tag. |
| Fort | The release you install. `sudo fort doctor` (row D02) prints the pair that is running. |

Never install a different OpenShell under a Fort release by hand. OpenShell's extension interface is a preview and can change without notice, so only the pinned pair is supported.

## Model providers

An agent calls its model provider directly, with a placeholder instead of the real key. The gateway swaps in the real credential on the wire, only for the hosts you allowed and only from the programs you listed in the agent's policy. Register a provider with `fort provider add <kind>` ([Install](install.md#5-add-a-model-provider)); the key always comes from a file, an environment variable or standard input.

**Provider endpoints with a private certificate authority.** On the docker driver in v0, an AI provider reached through a private (non-public) certificate authority is not supported: the sandbox proxy checks the provider's certificate against the public roots of the OpenShell supervisor image only, and Fort has no setting to add another.

| Kind | You give | The agent sees | Checked |
|---|---|---|---|
| `anthropic` | `--api-key-file` (or `--api-key-env`, `--api-key-stdin`, or a hidden prompt at a terminal) | `ANTHROPIC_API_KEY` | Yes: Claude Code and the Anthropic Python SDK, against the real API. |
| `openai` | An API key, as above | `OPENAI_API_KEY` | Not checked against the real API. The credential path is the same as `anthropic`'s, which was. |
| `openai-compatible` | `--base-url`, `--auth bearer\|header:<name>\|none`, a key unless `--auth none`; `--allowed-ip` for a private address | The key in `OPENAI_API_KEY` and the address in `OPENAI_BASE_URL` (names are settable with `--key-env` and `--base-url-env`) | Yes, against a stand-in server at a private address. |
| `azure-openai` | `--endpoint https://<resource>.openai.azure.com`, a resource key, optional `--api-version` | `AZURE_OPENAI_API_KEY`, `AZURE_OPENAI_ENDPOINT`, `OPENAI_API_VERSION` | Not checked. |
| `bedrock` | `--region` (repeat for more), and either `--role-arn` (optional `--external-id`, `--session-name`, and `--source-keys-env`, which reads the AWS keys from your environment) or `--static-keys` | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, and the region | Not checked. |
| `vertex` | `--project-id`, `--region` (repeat for more), `--service-account-key-file` | `GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN`, the project and the region | Not checked. |

What to know for each kind:

- **anthropic.** Fort allows only `POST /v1/messages` and two small settings reads on `api.anthropic.com`. Other API paths (`count_tokens`, batches, models, files) are denied in this release.
- **openai-compatible.** The address must be `https`. A private address (RFC 1918) must be listed with `--allowed-ip`. Plain HTTP is refused unless an administrator sets `providers.allow_insecure_http` and the address is private. An endpoint with no key uses `--auth none`.
- **azure-openai.** Resource keys only (sent as the `api-key` header). Microsoft Entra ID sign-in is not supported. The host must be `<resource>` followed by `openai.azure.com`, `cognitiveservices.azure.com` or `services.ai.azure.com`; wildcards are refused.
- **bedrock.** Requests are signed by the proxy, so the agent holds no real key. The default mode (`--role-arn`) uses the gateway's own AWS credentials, for example the VM's instance profile, to assume the role; the gateway refreshes the short-lived credentials before they expire. `--static-keys` stores long-lived keys and warns you; an administrator can turn it off with `providers.allow_static_aws_keys = false`. A request body above 10 MiB is refused.
- **vertex.** The gateway mints a short-lived token from your service-account key. The agent must send it itself, as `Authorization: Bearer $GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN`. Google's Application Default Credentials and the metadata server are not available inside a sandbox.

Every provider is subject to these limits:

- The agent must speak plain HTTPS requests over HTTP/1.1 (no gRPC to providers, no HTTP/2). The sandbox's proxy only negotiates HTTP/1.1.
- The agent's TLS library must trust the sandbox's certificate authority. Fort's environment variables cover most clients. Java (its own trust store), clients pinned to bundled roots and certificate pinning do not work unless the image is set up for it. See [Agent integration](agent-integration.md).
- Fort checks which host and which program, not which model. Model allow-lists, spending limits, prompt inspection and OpenAI or Anthropic subscription logins are not supported in this release.

## Identity providers

People sign in with OIDC through the device-code flow. Any OIDC issuer that supports it for a public client may work. These were tried:

| Identity provider | Status | What to know |
|---|---|---|
| Keycloak 26 | Checked | Group claims arrive in full, including with 250 groups. It returns a complete verification link. |
| Google Workspace | Checked for approval step-up only | The ID token has **no groups**: bind roles to people, not groups. It sends no `auth_time`, and returns the verification address as `verification_url`; Fort accepts both spellings and shows the code beside it. The console needs a separate "web application" client with a client secret ([Console](console.md)). The client secret setting applies to approval step-up; the CLI's device sign-in (`fort login`) has no client-secret setting, so `fort login` was not shown to work with a Google client that requires one. |
| Okta, Microsoft Entra ID, Auth0 | Not checked | No tenant was available. They may work if they support the device grant for a public client, but group claims differ between them (Entra reports "overage" for large group lists, Okta needs a custom claim). Try them in a test install first. |

**Step-up sign-in.** Every approval needs a fresh sign-in by the approver. Neither Keycloak nor Google forces a new sign-in on request, so Fort's default is `step_up_freshness = "device_code"`: the approver typing this approval's one-time code into their own signed-in browser is the fresh human act. Set `auth_time` for an IdP that really forces a new sign-in; it then requires an `auth_time` claim at most two minutes old. With Google, `auth_time` would reject every approval, because Google sends none. [Approvals](approvals.md) has the setup for each.

OIDC needs `fortd` to reach the issuer, and the VM's clock to be right.

**Local accounts.** An install can instead (or also) sign people in to the console with a username and password that Fort keeps, with no identity provider: `sudo fort up --local-auth` ([Local accounts](local-accounts.md)). Local people use the browser only; the CLI and assistants keep using a company login or service-account tokens. A rule that sets `ask.step_up: oidc` cannot be confirmed by a local person. This is a password check, not a second factor (see the [threat model](threat-model.md)). Fort's [Terraform templates](../../deploy/terraform/customer/README.md) for AWS and Google Cloud can launch an install in this mode, without any identity provider settings.

## Chat and MCP clients

| Client | Status | What to know |
|---|---|---|
| Slack | Approvals by Socket Mode: no inbound address, no webhook. | `fort up` turns it on from the app's two tokens and its ids. Cards go to one default channel; the Stop agent button works, and there is no `/fort stop` command. See [Approvals](approvals.md#approve-from-slack). |
| Operator MCP server (`fort mcp`) | Claude Code and Claude Desktop, and any client that speaks MCP version 2025-03-26, 2025-06-18 or 2025-11-25 | Runs on your machine over standard input and output, signed in as you. `fort mcp --read-only` removes approve, deny and stop. Add it with `claude mcp add fort -- fort mcp`. |

The operator MCP server can start an approval but cannot finish one, whichever client you use: the person still signs in at the IdP. How the sign-in is shown depends on the client. A client that supports "URL" prompts opens the link; one with "form" prompts shows the link and code; one with neither gets the code in the tool result. Which prompt each client shows has only been read from the clients' documentation, not tried.

## What your agent needs

An agent is a container image (pinned by digest) that runs as a non-root user and calls its model and tools over ordinary HTTPS. [Agent integration](agent-integration.md) has the full list. Everything Fort may contact from the VM is listed in the [Threat model](threat-model.md).
