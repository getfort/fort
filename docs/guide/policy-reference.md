# Policy reference

The policy repo is a folder of YAML files that says which agents exist, what each one may reach, and which of its tool calls are allowed, need a person's approval, or are refused. You keep it in git, check it with `fort policy validate`, and send it to Fort with `fort apply`. This page lists every key.

**You will need:** the `fort` command, and the example repo in [`examples/first-agent`](examples/first-agent), which the snippets below build on. You do not need a running server to read this page or to run `fort policy validate`.

Read [Install Fort on one VM](install.md) first if you have not run `fort up`. The people who decide `ask` outcomes are covered in [Approvals](approvals.md); who may apply a policy is in [Roles and access](rbac.md).

## The repo layout

`fort init` writes the smallest valid repo into the current folder, or into the folder you name. It refuses a folder that is not empty unless you add `--force`.

```bash
fort init my-policy
```

```text
my-policy/
  fort.yaml                          kind: Bundle
  projects/
    main/
      project.yaml                   kind: Project
```

You add the rest. A project holds agents, tool servers and rulesets:

```text
<repo>/
  fort.yaml                           required
  projects/
    <project>/
      project.yaml                    required
      agents/<agent>.yaml             kind: Agent        up to 100 per project
      tool-servers/<server>.yaml      kind: ToolServer   up to 50 per project
      rulesets/<ruleset>.yaml         kind: Ruleset      up to 100 per project
```

The rules of the layout:

- The file name (without `.yaml`) must equal the document's `name`, and the folder decides which `kind` the file must have.
- Only `.yaml` files count. `.yml` is an error. One YAML document per file.
- Every `projects/<p>/` folder needs its `project.yaml`.
- Markdown files are ignored only at the repository root and directly inside `projects/<p>/`; a `.md` file inside `agents/`, `tool-servers/` or `rulesets/` is an error (E0301). Anything under a folder whose name starts with `.`, and root-level `README…`, `LICENSE…`, `NOTICE…` and `docs/` are ignored too. A root-level `tests/` folder is reserved (E0302). Any other file is an error, so a stray `notes.txt` stops the bundle.
- Symlinks and hard links are refused.
- Roles and bindings never live in the repo. A `roles/` folder or a `role_bindings` key is an error: you manage them with `fort role` (see [Roles and access](rbac.md)).

The YAML dialect is strict on purpose, so a file reads the same everywhere. There are no anchors, aliases, merge keys or tags (`&`, `*`, `<<`, `!!str`). Duplicate keys are errors. An empty value or `null` is never accepted: leave the key out. Numbers are not turned into strings, so quote a value such as `"8080"` when a string is expected. A file may be at most 256 KiB and a bundle at most 4 MiB and 2,000 files.

### Common value types

| Type | Rule |
|---|---|
| `name` | `^[a-z0-9][a-z0-9-]{0,62}$`: agents, tool servers, rulesets, secrets, egress entries |
| project name | starts with a letter and ends with a letter or digit, up to 19 characters of `a-z`, `0-9`, `-`, and equal to its folder name |
| provider name | `^[a-z][a-z0-9-]{0,30}$` |
| `duration` | one number and one unit, `s`, `m` or `h`: `30s`, `15m`, `2h` |
| `image` | `<registry-host>/<path>[:tag]@sha256:<64 hex digits>`. A digest is required; a tag alone is refused |
| host | a lowercase DNS name, an OpenShell wildcard such as `*.example.com` or `**.example.com`, or an IP address. A name whose last label starts with a digit is refused |
| binary | an absolute path with no `..` and no `{` or `}`. The first segment must be literal |

## The bundle: `fort.yaml`

| Key | Required | Default | Notes |
|---|---|---|---|
| `kind` | yes | | `Bundle` |
| `schema_version` | yes | | must be `1` |
| `description` | no | empty | up to 1,024 characters |

## The project: `project.yaml`

| Key | Required | Default | Notes |
|---|---|---|---|
| `kind` | yes | | `Project` |
| `name` | yes | | equal to the folder name. Names starting with `fort-` are reserved, and so is `default`, which is OpenShell's own workspace |
| `description` | no | empty | up to 1,024 characters |
| `labels` | no | none | text only, never used for decisions |

A project is also the unit for permissions: a role can be bound to one project (see [Roles and access](rbac.md)), and providers and tool secrets are registered per project.

## An agent: `agents/<name>.yaml`

An agent is a program in a container image that Fort runs in its own sandbox. The sandbox can reach only what the file below lists.

| Key | Required | Default | Notes |
|---|---|---|---|
| `kind`, `name` | yes | | `Agent`, and the file name |
| `description`, `labels` | no | empty | as for a project |
| `image` | yes | | by digest |
| `command` | yes | | 1 to 256 strings. Required because without it OpenShell starts a login shell |
| `args` | no | none | 0 to 256 strings, appended to `command`. No shell parsing |
| `env` | no | none | plain settings only. Never put a secret here: the values are stored and readable by anyone with `policy:read` |
| `binaries` | yes | | 1 to 32 absolute paths: the only programs allowed to use the network |
| `resources` | no | 1.0 CPU, 1,024 MB | `cpus` 0.1 to 64.0, `memory_mb` 64 to 262,144 |
| `restart` | no | `on_failure` | `never`, `on_failure` or `always`. After 10 crashes in a row Fort stops the agent and records it |
| `providers` | no | none | up to 6 model providers, by name |
| `egress` | no | none | up to 64 entries, see below |
| `tool_access` | no | none | up to 32 entries, one per tool server |

Things the compiler refuses in `env`: names starting with `OPENSHELL_` or `FORT_`, the proxy variables in any letter case (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `ALL_PROXY`), the certificate and loader variables (`SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `LD_PRELOAD`, `LD_LIBRARY_PATH`), every credential variable Fort's provider templates use, whichever providers you declare (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_API_VERSION`, `AZURE_OPENAI_API_KEY`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN`), the other variables a declared provider sets, the two telemetry switches `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` and `DISABLE_TELEMETRY` for an agent with an `anthropic` provider, and any value containing `openshell:resolve:`. The checks for the variables a declared provider sets and for the telemetry switches depend on the registered providers, so they run with `fort policy validate --server` or at apply. A tool server's `env` and the `env` of its `credentials` entries are held to the same names (except the telemetry switches). A name that looks like a secret (`token`, `secret`, `password`, `api_key`) is a warning.

Fort adds two settings you can read in the agent: `FORT_AGENT=<project>/<agent>`, and for each tool server `FORT_TOOL_<SERVER>_URL`, where `<SERVER>` is the server name in capitals with `-` turned into `_`. See [Agent integration](agent-integration.md).

`binaries` matters more than it looks. Only these programs may open network connections, and an interpreter path such as `/usr/local/bin/python3.12` lets every script run by that interpreter through. Prefer a dedicated entrypoint program, and name the real path, not a symlink.

### Model providers

`providers` lists the names of providers you registered for the project. The policy never holds keys, hosts or regions; those come from the registration, which keeps the secret out of git.

| Provider kind | What you give `fort provider add` |
|---|---|
| `anthropic`, `openai` | an API key: `--api-key-file`, `--api-key-env`, `--api-key-stdin`, or a hidden prompt at a terminal |
| `openai-compatible` | `--name`, `--base-url`, and optionally `--auth`, `--key-env`, `--allowed-ip` |
| `azure-openai` | `--name`, `--endpoint`, an API key |
| `bedrock` | `--name`, `--region`, and `--role-arn` or `--static-keys` |
| `vertex` | `--name`, `--project-id`, `--region`, `--service-account-key-file` |

```bash
fort provider add anthropic --project main --api-key-stdin
fort provider list
```

A provider belongs to one project. Give `--project`, or set a project in your context; `fort provider add` refuses without one, before it reads the key.

**A `bedrock` provider with `--role-arn`, and a `vertex` provider, can take a few minutes to add or rotate.** The gateway refreshes these credentials itself, and the OpenShell release Fort uses does that only on a sweep every 60 seconds, so Fort waits for the first refresh, up to `providers.refresh_ready_timeout_secs` (90 s by default). At the defaults the server can take up to 3 minutes to answer. `fort provider add` and `fort provider rotate` wait `--timeout` plus 3 minutes (210 s with the default 30 s `--timeout`). The setting may be 5 to 300 s. When it is 120 s or more, `--timeout` must be more than the setting minus 90 s, for example `fort provider rotate <name> --project <project> --timeout 4m` at 300 s; otherwise the command can exit `7` while Fort still finishes the change or undoes it, and `fort provider get <name> --project <project>` shows which. `fortd` warns at start-up when the setting is under 65 s, because a wait that short can miss the sweep.

Declaring a provider adds a network rule to that agent for the provider's own host, so you never write it as `egress`. An `egress` entry that overlaps a provider host is an error. A name that is not registered in the project fails only at apply time (`fort policy validate --server` finds it earlier).

## What an agent may reach on the network: `egress`

An agent reaches model providers through `providers` and tools through `tool_access`. Everything else is `egress`, and the default is none.

| Key | Required | Default | Notes |
|---|---|---|---|
| `name` | yes | | unique within the agent |
| `host` | yes | | a host as above |
| `ports` | yes | | 1 to 16 ports |
| `protocol` | no | `rest` | `rest` or `tcp`. `mcp`, `json-rpc`, `graphql` and `websocket` are refused: tool traffic goes through `tool_access` |
| `access` | `rest` only | | `read-only`, `read-write` or `full` |
| `rules` | `rest` only | | 1 to 64 entries of `method` (`GET`, `HEAD`, `OPTIONS`, `POST`, `PUT`, `PATCH`, `DELETE` or `"*"`) and `path` (starts with `/`; `*` and `**` are wildcards) |
| `allowed_ips` | no | none | up to 16 CIDRs. Needed to reach a private address through a wildcard host |
| `binaries` | no | all of the agent's | a subset of the agent's `binaries`, written exactly the same way. An empty list is refused |

A `rest` entry takes exactly one of `access` or `rules`. A `tcp` entry takes neither. Fort never turns TLS checking off, and every rule is enforced, not just logged.

An entry is refused when its host is loopback, link-local, `localhost`, a cloud metadata address, `host.openshell.internal`, or overlaps a backend of any tool server in the bundle: a governed tool must be reached through its tool server, not around it.

This agent, added to the example repo, has one entry of each kind. The second entry lets only `curl` post to one path.

```yaml policy-example
# file: projects/main/agents/reporter.yaml
kind: Agent
name: reporter
description: Posts a weekly summary and reads PagerDuty
image: registry.example.com/reporter@sha256:3333333333333333333333333333333333333333333333333333333333333333
command: ["/usr/local/bin/reporter"]
args: ["--weekly"]
env:
  REPORT_CHANNEL: ops-weekly
binaries: ["/usr/local/bin/reporter", "/usr/bin/curl"]
resources: { cpus: 0.5, memory_mb: 512 }
restart: on_failure
providers: [anthropic]
egress:
  - name: pagerduty
    host: api.pagerduty.com
    ports: [443]
    access: read-only
  - name: summary-post
    host: hooks.example.com
    ports: [443]
    rules:
      - { method: POST, path: "/services/weekly/**" }
    binaries: ["/usr/bin/curl"]
  - name: metrics-db
    host: metrics.internal.example.com
    ports: [5432]
    protocol: tcp
```

## Which tools an agent may call: `tool_access`

Each entry names one tool server of the same project and says which calls to it are decided how.

| Key | Required | Default | Notes |
|---|---|---|---|
| `server` | yes | | a tool server in the project. One entry per server |
| `rulesets` | no | none | up to 16 rulesets of the project that are bound to this server |
| `rules` | no | none | up to 256 rules written here, see [Rules](#rules) |
| `methods` | no | none | extra MCP methods to allow, see below |

Always allowed, without a rule: `initialize`, `notifications/initialized`, `notifications/cancelled`, `tools/list` and `ping`. `tools/call` is the one governed by rules. `methods` may add only `notifications/progress`, `notifications/roots/list_changed`, `resources/list`, `resources/templates/list`, `resources/read`, `resources/subscribe`, `resources/unsubscribe`, `prompts/list`, `prompts/get`, `completion/complete` and `logging/setLevel`. Those methods carry no argument rules, so `fort policy diff` reports each one you add as a widening.

An entry whose rules contain no `allow` or `ask` gives warning W0406: the agent could list tools but never call one.

## A tool server: `tool-servers/<name>.yaml`

A tool server is a container that speaks MCP. Fort runs it, keeps its secrets, and puts every call through the gate. The full example is [`docs-tools.yaml`](examples/first-agent/projects/main/tool-servers/docs-tools.yaml).

| Key | Required | Default | Notes |
|---|---|---|---|
| `kind`, `name` | yes | | `ToolServer`, and the file name. The name appears in the URL `/tools/<name>/mcp` |
| `description` | no | empty | up to 1,024 characters, for display |
| `image` | yes | | by digest |
| `registry_auth` | no | none | the name of a tool secret of kind `registry`, for a private registry |
| `listen` | no | port 8080, path `/mcp` | `port` 1 to 65,535 and `path` |
| `transport` | no | `streamable-http` | the only value in v0 |
| `command`, `args` | no | the image's entrypoint | |
| `run_as` | no | | `"uid:gid"`. Root is refused unless you also set `allow_root: true` |
| `allow_root` | no | `false` | `true` lets `run_as` name root |
| `env` | no | none | plain settings, same rules as an agent |
| `credentials` | no | none | up to 16 entries of `secret` (a tool secret of this project) and `env` (the variable the server reads it from) |
| `backends` | yes | | may be `[]`. Each entry has `host` or `cidr`, and optionally `ports`. Lists everything this server talks to, so no agent can be given a path around it |
| `resources` | no | 0.5 CPU, 256 MB, 256 processes | `cpus` 0.1 to 16.0, `memory_mb` 32 to 65,536, `pids` 16 to 4,096. A default install's tool host takes at most 4.0 CPUs and 8,192 MB (`toolhost.max_cpus` and `toolhost.max_memory_mb`, which have no `fort up` flag): a larger value validates and applies, but the tool server does not start |
| `health` | no | a TCP connect check | `path` for an HTTP check |
| `mcp` | no | MCP versions 2025-03-26, 2025-06-18 and 2025-11-25 | `versions` (those three and 2026-07-28) and `max_body_bytes` (1,024 to 1,048,576) |
| `timeouts` | no | 120 s | `response_headers_secs`, 1 to 600 |
| `tools` | yes | | 1 to 256 entries of `name`, optional `description`, and `destructive`. A tool name matches `^[A-Za-z0-9_.-]{1,128}$` |

`tools` is the full list of what an agent may call. A call to a tool that is not listed is refused even if the server has it (the sandbox answers `policy_denied` first; `arc_deny_unknown_tool` is what Warden's gate says if the call reaches it), so a server that offers more than you declared is harmless. `destructive: true` is a hint to the linter: a rule with no `when` that allows a destructive tool gives warning W0602.

Secrets are never in the repo. Store one before you apply:

```bash
fort tool secret set main/wiki-token --from-stdin
fort tool secret list main
```

## A ruleset: `rulesets/<name>.yaml`

A ruleset is a list of rules bound to one tool server, so several agents can share them.

| Key | Required | Default | Notes |
|---|---|---|---|
| `kind`, `name` | yes | | `Ruleset`, and the file name |
| `description` | no | empty | up to 1,024 characters |
| `server` | yes | | the tool server it governs |
| `applies_to` | no | `listed` | `listed`: only agents that list it. `all`: every agent of the project that has a `tool_access` entry for `server` |
| `rules` | yes | | 1 to 256 rules |

Use `applies_to: all` for guardrails, so a new agent cannot forget them. This one stops every agent from reading a path under `/hr/`:

```yaml policy-example
# file: projects/main/rulesets/wiki-guardrails.yaml
kind: Ruleset
name: wiki-guardrails
description: Rules every agent of the project gets for docs-tools
server: docs-tools
applies_to: all
rules:
  - id: no-hr-pages
    description: Nothing reads the HR area of the wiki
    tools: [read_page]
    when:
      - { arg: $.path, glob: "/hr/*" }
    outcome: deny
    reason: hr_pages_off_limits
```

## Rules

A rule says what happens to calls of some tools. It can be written inline under `tool_access[].rules` or in a ruleset.

| Key | Required | Default | Notes |
|---|---|---|---|
| `id` | yes | | `^[a-z0-9][a-z0-9-]{0,62}$`, unique within its file. It appears in the ledger as `<project>/agents/<agent>#<id>` |
| `description` | no | empty | up to 512 characters |
| `tools` | yes | | 1 to 64 tool names. `*` matches any run of characters and `?` one character. Each pattern must match at least one declared tool |
| `when` | no | none | up to 32 conditions on the call's arguments, all of which must hold. None means every call to `tools` |
| `outcome` | yes | | `allow`, `ask` or `deny` |
| `reason` | `ask` and `deny` | | a short word for why. Not allowed on `allow` |
| `ask` | no | defaults below | only on `ask` rules |

The `reason` is lower case letters, digits and `_`, starts with a letter, and is at most 55 characters. A few words are reserved for Fort's own codes and refused: `no_matching_rule`, `unknown_tool`, `tool_server_not_allowed`, `arguments_not_object`, `method_not_allowed`, `transport_not_allowed`, `approval_cap`, `approval_rate`, `sandbox_unknown`, `sandbox_mismatch`, `entry_config`, `target_unknown`, `server_unknown`, `header_abuse`, `http_method`, `stopped`, and anything starting `mcp_`, `a2a_`, `limit_` or `declined_`.

There is no `or` and no nesting inside a rule. Write two rules instead; each stays easy to diff and has its own id in the ledger.

## Outcomes and which one wins

| Outcome | What happens to the call |
|---|---|
| `allow` | it goes to the tool server |
| `ask` | it waits for a person; see [Approvals](approvals.md) |
| `deny` | it is refused and never reaches the tool server |

Every rule that matches a call is collected, and the strictest outcome wins: **deny, then ask, then allow**. Order in the file does not matter. If no rule matches, the call is denied as `no_matching_rule`. There is no "ask by default": a catch-all `ask` rule would override every `allow`.

When several rules of the same outcome match:

- Several denies: the reason of the rule with the smallest id (alphabetically, including its file) is the one reported. All matching ids are recorded.
- Several asks: the strictest options are merged. The shortest `expiry`, `allow_run_grant` only if every rule allows it, `step_up: oidc` if any rule asks for it, and the highest `quorum`.

## Conditions: `when`

A condition looks at one argument of the tool call. Write the path with `arg`, and exactly one operator.

```yaml
when:
  - { arg: $.space, in: [drafts, sandbox] }
  - { arg: $.options.dry_run, equals: false }
```

The path starts with `$` and uses `.name`, `["quoted name"]`, `[0]` for an array position, and at most one `[*]` for every element of an array. At most 16 steps; a bare `$` is refused.

| Operator | Operand | Meaning |
|---|---|---|
| `equals`, `not_equals` | one string, whole number, decimal or `true`/`false` | the value is, or is not, that |
| `in`, `not_in` | a list of 1 to 256 values of one kind | the value is, or is not, one of them |
| `glob`, `not_glob` | a string | the whole value matches. `*` is any run of characters, `?` one character, `\` escapes |
| `regex`, `not_regex` | a string | the whole value matches this regular expression. Add `(?i)` for any case |
| `gt`, `gte`, `lt`, `lte` | a number | numeric comparison |
| `between` | `[low, high]` | inclusive, low not above high |
| `present`, `absent` | `true` | the argument exists (even if `null`), or does not |

A number written without a `.` is a whole number; one with a `.` is a decimal. To compare with fractions, write the bounds as `5.0`. Strings are never read as numbers.

Paths with `[*]` take `equals`, `not_equals`, `in`, `not_in`, `glob`, `not_glob`, `regex` and `not_regex`, plus `each: any` or `each: all`. The default is `any` in `deny` and `ask` rules and `all` in `allow` rules, so an `allow` rule must hold for every element.

What happens to an argument that is missing or the wrong type:

- Missing: every operator except `absent` is false. A rule that needs `$.space` does not match a call without it.
- Wrong type (for example a number where `in` lists strings): the condition is **true in `deny` and `ask` rules and false in `allow` rules**. Strange input can only make a call less permitted.

For one tool, every condition on the same path, across all rules of the project, must expect the same kind of value (E0504). The type belongs to the tool, not to a rule.

## `ask` options

An `ask` rule may have an `ask:` block. Every key is optional.

| Key | Default | Range | Meaning |
|---|---|---|---|
| `expiry` | `15m` | `1m` to `24h` | how long the request waits. It never extends: a two-person request that is not complete in time simply expires |
| `allow_run_grant` | `false` | `true` or `false` | may the approver choose "for the rest of this run"? A run grant covers the same tool with the same arguments only. By default it lasts at most 8 hours or 100 uses, and it ends when the agent moves to a new sandbox |
| `summary` | none | one line, up to 280 characters | shown on the approval card as quoted text. No line breaks or invisible characters |
| `step_up` | `any` | `any` or `oidc` | `any`: a linked Slack user pressing the button counts as the sign-in. `oidc`: the approver must sign in again in a browser |
| `quorum` | `1` | 1 to 5 | how many different people must approve |

`quorum` is valid only here, inside `ask:`. A `quorum` anywhere else is an error. How a two-person approval works is in [Approvals](approvals.md#two-person-approvals).

An approval needs the larger of the rule's `quorum` and the install-wide minimum, the daemon setting `approvals.required_approvals` (1 to 5, default 1). `fort up` has no flag for it and editing `fortd.toml` is config drift, so in practice only a rule's `quorum` asks for more people: set it on every rule that needs two.

## What the agent sees

The agent never sees a policy. It sees one short code when a call is not allowed. The gate answers a refused `tools/call` with HTTP 403 and puts a `reason_code` in the body:

| Result | Code the agent sees | What it means |
|---|---|---|
| deny rule with a `when` | `arc_deny_<reason>` | the `reason` of the rule that won, when the tool is also named by an allow or ask rule so the call reaches the gate. Do not retry the same call |
| deny rule with no `when` | `policy_denied` | the sandbox blocks the tool before the gate: no `arc_deny_` code, and the gate records nothing |
| nothing matched | `arc_deny_no_matching_rule` | an allow or ask rule names the tool, but none matched this call |
| tool no allow or ask rule names, or not declared | `policy_denied` (`arc_deny_unknown_tool` if an undeclared tool reaches the gate) | the sandbox lets through only the tools an allow or ask rule names that the server declares |
| server not listed | `policy_denied` (`arc_deny_server_unknown` if it reaches the gate) | the agent has no `tool_access` entry for this server, so the sandbox has no endpoint for it |
| ask | `arc_ask_<approval id>` | a person has been asked. Retry the same call; while it is pending you get the same code |
| a person said no | `arc_deny_declined_<approval id>` | do not retry for 15 minutes |
| stopped | `arc_stop_agent`, `arc_stop_all` | stop work |
| Fort could not decide | `arc_fail_<cause>` | retry later with a back-off |

The `<approval id>` is a 26-character lower case ID. The rule ids that matched are in the ledger, never in the code the agent sees. The code an agent should react to, and how often to retry, is in [Agent integration](agent-integration.md).

## Worked example

The example agent from [`examples/first-agent`](examples/first-agent) has three rules for the `docs-tools` server. The rest of this page adds two more rulesets. Here is what each call does:

| Call by `helper` | Rules that match | Result |
|---|---|---|
| `search_pages` | `read` | allowed |
| `read_page` with `path` `/hr/salaries` | `read` allows, `no-hr-pages` denies | denied: `arc_deny_hr_pages_off_limits` |
| `delete_page` with `space` `drafts` | `tidy` | asked: `arc_ask_<id>` |
| `delete_page` with `space` `legal` | `protected` | denied: `arc_deny_protected_space` |
| `delete_page` with `space` `handbook` | none | denied: `arc_deny_no_matching_rule` |
| `delete_page` with no `space` | none | denied: `arc_deny_no_matching_rule` |
| `delete_page` with `space` `42` | `tidy` and `protected` (wrong type counts as a match) | denied: `arc_deny_protected_space` |
| `export_pages` | | denied: `policy_denied` |

To add a rule for the handbook that needs two different people, put it in a ruleset the agent lists. The compiled agent keeps its other rules.

```yaml policy-example
# file: projects/main/rulesets/wiki-two-person.yaml
kind: Ruleset
name: wiki-two-person
description: Deleting from the handbook needs two different people
server: docs-tools
rules:
  - id: handbook-two-people
    tools: [delete_page]
    when:
      - { arg: $.space, equals: handbook }
    outcome: ask
    reason: handbook_needs_two_approvers
    ask:
      quorum: 2
      expiry: 2h
      step_up: oidc
      summary: Delete a page from the handbook
```

Then the agent file lists it. This is the example agent again, with one added line, `rulesets`. A file with the same name replaces the original:

```yaml policy-example
# file: projects/main/agents/helper.yaml
kind: Agent
name: helper
description: Answers questions from the wiki and tidies it up with a person's approval
image: registry.example.com/wiki-helper@sha256:2222222222222222222222222222222222222222222222222222222222222222
command: ["/usr/local/bin/python3.12", "-m", "wiki_helper"]
binaries: ["/usr/local/bin/python3.12"]
resources: { cpus: 1.0, memory_mb: 1024 }
restart: always
providers: [anthropic]
egress: []
tool_access:
  - server: docs-tools
    rulesets: [wiki-two-person]
    rules:
      - id: read
        tools: [search_pages, read_page]
        outcome: allow
      - id: tidy
        tools: [delete_page]
        when:
          - { arg: $.space, in: [drafts, sandbox] }
        outcome: ask
        reason: deleting_needs_approval
        ask:
          expiry: 15m
          allow_run_grant: true
          summary: Delete a wiki page
      - id: protected
        tools: [delete_page]
        when:
          - { arg: $.space, in: [policies, legal] }
        outcome: deny
        reason: protected_space
```

A `delete_page` call with `space` `handbook` is now asked, and needs two approvers.

## Check, compare and apply

The workflow is the same every time: edit, validate, diff, apply.

### 1. Validate

```bash
fort policy validate
```

This runs every local check and needs no server. It exits 0 when the repo is valid (warnings allowed), 1 when there are errors, 2 for a bad command line, and 4 when it could not read the files. Add `--strict` to turn warnings into errors in CI, and `--format json` for a machine-readable report. `--server` also runs the checks that need the server: unknown providers (E0404), missing tool secrets (E0407) and addresses that clash with Fort's own network (E0606). Put it last on the line.

Every finding names the file, line and column. The ones you meet most:

| Code | Meaning |
|---|---|
| E0201 | unknown key, usually a typo |
| E0202, E0203, E0204, E0205 | a required key is missing, has the wrong type, a bad value, or is out of range |
| E0206, E0207 | `name` is not the file name, or `kind` does not match the folder |
| E0209, E0210 | a reserved project name: one starting with `fort-`, or `default` |
| E0301 | a file the layout does not allow |
| E0405 | a tool pattern matches no declared tool |
| E0504 | one argument is used as two different kinds of value |
| E0505 | the `reason` is invalid or reserved |
| E0506 | `ask` options on a rule that is not `ask`, or out of range |
| E0601, E0603, E0607 | an egress entry overlaps a tool backend, a provider host, or a forbidden address |
| E0701 | a key Fort does not support yet (such as `limits` or `models`), or `quorum` outside `ask:` |
| E0702 | roles or bindings in the repo |
| W0406, W0602 | an entry that can only list tools, or an unguarded allow on a destructive tool |

### 2. Diff

```bash
fort policy diff
```

This compares your folder with what is running and lists the changes, **widenings first**. A widening is a change that can let an agent do something it could not, or ask a person less. Anything Fort cannot prove harmless counts as a widening. The report also says which permissions the apply needs. Read it like a code review: a widening you did not mean is the thing to catch.

To compare two folders without a server, use `--offline`:

```bash
fort policy diff --from <old-folder> --to <new-folder> --offline
```

It exits 0 when nothing changed in meaning, 1 for changes without widenings, 2 for changes with widenings when you add `--fail-on-widening`, 3 when a side is invalid, and 4 when it could not run. A CI job can use `--fail-on-widening` to require a person to look.

### 3. Apply

```bash
fort apply --dry-run
fort apply
```

`--dry-run` checks everything and changes nothing. A plain `fort apply` in a terminal shows that preview and asks before it applies; `--yes` skips the question. The whole bundle is applied or none of it. What happens to a running agent depends on what changed:

| Change | Effect on the running agent |
|---|---|
| Rules and rulesets | The gate uses them at once. The sandbox keeps running. |
| Egress, or the methods of a `tool_access` entry | The sandbox's network policy is updated in place. The sandbox keeps running. |
| Adding or removing a `tool_access` entry | The sandbox is replaced: the `FORT_TOOL_<SERVER>_URL` variables in its environment change. |
| Any change to a tool server's spec (image, command, tools, backends, credentials, resources) | Fort replaces that server's container. A change to its `description` alone does nothing. |
| Image, command, environment, resources, `restart`, providers or binaries | The sandbox is replaced: Fort stops and deletes it and starts a new one. |

| Flag | What it does |
|---|---|
| `--wait` | return when every affected agent has settled, meaning its running sandbox carries the new settings. `--wait-timeout 5m` changes the 10 minute limit |
| `--expected-hash <hash>` | refuse unless the active bundle has this hash. Use it in CI so two applies cannot race |
| `--allow-removals` | allow removing a project and all its agents and tool servers. `--yes` never implies it |
| `--pre-approve` | have a person sign in to approve this bundle for a service account to apply once (see below). Nothing is applied. It cannot be combined with `--wait`, `--wait-timeout`, `--allow-removals`, `--yes` or `--dry-run` |

**A widening apply needs a person.** Any apply whose diff has a widening (see `fort policy diff`) needs a person's fresh sign-in, and the first apply, which adds agents, is one. A person with a company login runs `fort apply` and signs in, and it goes through. A service account (such as CI or the bootstrap account) is refused with `step_up_unavailable` (exit 6) unless a person has pre-approved that exact bundle, over the policy that is active now, with `fort apply --pre-approve <folder>`. The pre-approval is usable once and lasts 24 hours, and the person who gave it cannot approve the affected agents' calls afterwards ([Approvals](approvals.md#who-may-decide)). See [Install](install.md#6-your-first-agent). Without a way for a person to sign in, an install cannot apply a first agent: use a company login (OIDC) or [local accounts](local-accounts.md). With local accounts the person confirms with their password in the console, and a service account pre-approves with `fort apply --pre-approve --approver <login>` ([how it works](local-accounts.md#an-operational-account-for-scripts)).

An apply that would remove a project is refused with exit 6 unless you pass `--allow-removals`. An invalid bundle also exits 6, and `fort apply` first prints the server's diagnostics (code, file, line and message) as `fort policy validate` does: on stderr in table output, as `policy validate`'s JSON document with `-o json`, and only the errors with `-q`. The person applying needs `policy:apply` on every project the change touches, plus `agents:create` for a changed sandbox and `tools:manage` for a changed tool server (see [Roles and access](rbac.md)). The person who applied a change, or pre-approved it, cannot approve that agent's risky calls afterwards ([Approvals](approvals.md#who-may-decide)).

Two more commands help:

```bash
fort policy hash
fort policy show --source active.tar
```

`hash` prints the hash of the folder; `show --source` saves the bundle that is running, with its source, to a file. `fort explain agent <project>/<agent>` shows what one agent may do in plain words (see [Trust you can check](trust.md)).
