# Agent integration

This page is for the person who builds the agent image. It says what your agent can rely on when it runs under Fort, and what it will see when Fort allows, asks about or denies something. Fort needs no SDK and no Fort-specific code in your agent: a normal HTTP client and a normal MCP client are enough, as long as your agent handles the answers described here.

You do not need the architecture document to follow it.

## How your agent reaches things

An agent runs in a sandbox with no network of its own. Two doors lead out, and both are declared in your [policy](policy-reference.md):

- **Models.** The agent calls the model provider directly over HTTPS, with a placeholder where the API key would be. The sandbox proxy checks that this program may reach this host and path, then swaps the placeholder for the real key on the way out. The real key never enters the sandbox. Fort is not on this path.
- **Tools.** The agent calls tools through MCP over HTTP at an address Fort puts in its environment. Every `tools/call` goes through Warden's gate, which allows it, asks a person, or denies it, and writes the decision to the [ledger](ledger.md). Only an allowed call reaches the tool server.

Anything else the agent tries to reach is refused by the sandbox.

## What your image must do

Fort cannot fix these from outside, so check them before you deploy.

1. **Run as a non-root user with a numeric UID of 1000 or more** (`USER 10001:10001` in the Dockerfile). An image that runs as root fails to start with `SANDBOX_PHASE_ERROR` and the message `workload identity must not contain UID or GID zero`.
2. **Make the image's working directory belong to that user.** `WORKDIR` creates the directory owned by root, and OpenShell refuses an image whose working directory the sandbox user cannot use. The agent never becomes ready: `fort apply --wait` ends with `error: failed: <project>/<agent>`, and the gateway's journal (`journalctl -u openshell-gateway`) says `Image workspace validation failed` and `rejected the image working directory`. Fort does not check this before you deploy, and neither `fort policy validate` nor `fort doctor` reports it. Give the directory to the user before the `USER` line:

   ```text
   WORKDIR /app
   COPY . /app
   RUN chown 10001:10001 /app
   USER 10001:10001
   ```

3. **List every program that calls a provider in `binaries`, by its real path.** The sandbox matches the resolved executable, not a symlink. If your agent runs through `/usr/bin/python3`, which points to `python3.12`, name `/usr/local/bin/python3.12` or wherever the real file is. A rule naming the symlink denies every connection. Listing an interpreter lets every script it runs connect, so prefer a dedicated entrypoint binary where you can.
4. **Make TLS clients trust the sandbox certificate authority.** The sandbox sets the usual variables (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`). Clients that ignore them do not work: Java with its own trust store, clients that pin their own roots (a Python client forced to `certifi`, Rust with bundled roots), and anything that pins certificates.
   Separately, on the docker driver in v0, an AI provider reached through a private (non-public) certificate authority is not supported: the sandbox proxy checks the provider's certificate against the public roots of the OpenShell supervisor image only, and Fort has no setting to add another.
5. **Use plain HTTP clients, HTTP/1.1, and REST transports.** No gRPC to providers. The proxy speaks only HTTP/1.1 to your client.
6. **Do not configure a proxy.** The proxy is transparent. There are no `*_PROXY` variables in the sandbox, and you cannot set them (see below).
7. **Send the credential variable as given, and do not check its format.** The placeholder does not look like a real key (it is not `sk-…`). Clients accept it. Do not write tests that expect a particular header name for the key, because libraries differ.
8. **Keep vendor telemetry off.** Fort sets the telemetry switches for Claude Code and allows it only the paths it needs. For any other client, set its opt-out yourself.

An agent with one binary and no shell is easier to reason about and to review than one with a toolbox. The agent card ([Trust you can check](trust.md)) shows what the sandbox will accept.

## What Fort puts in the environment

Your agent does not need to know any address in advance. Fort adds these variables to every agent. The `FORT_` and `OPENSHELL_` prefixes are reserved, so you cannot set them yourself and nothing you set can collide with them.

| Variable | Value |
|---|---|
| `FORT_AGENT` | The agent's name as `<project>/<agent>`. |
| `FORT_TOOL_<SERVER>_URL` | One per tool server in `tool_access`: `http://host.openshell.internal:7450/tools/<server>/mcp`. `<SERVER>` is the server's name in capitals with `-` turned into `_`. |
| The provider credential variable | A placeholder, never the key. Which variable depends on the provider kind (next table). |
| `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `DISABLE_TELEMETRY` | `1`, for agents that use an `anthropic` provider. |
| Certificate variables | Point at the sandbox certificate authority. |

The [first agent](install.md) of this guide declares the server `docs-tools`, so its environment holds `FORT_TOOL_DOCS_TOOLS_URL=http://host.openshell.internal:7450/tools/docs-tools/mcp`. Read the variable and connect to it. Do not copy the address into your image.

Variables you set in the agent's `env` must not be secrets, and must not be one of the names Fort owns: the proxy and certificate variables (`ALL_PROXY` in any letter case too), every provider credential variable in the next table whatever providers the agent declares, and, for an agent with an `anthropic` provider, the two telemetry switches above. The compiler rejects them. A tool server's `env` is held to the same names.

### Provider credentials

| Provider kind | Credential variable your client reads | Notes |
|---|---|---|
| `anthropic` | `ANTHROPIC_API_KEY` | Only `POST /v1/messages` and two Claude Code settings reads are allowed; other paths are denied. |
| `openai` | `OPENAI_API_KEY` | |
| `openai-compatible` | The variable you named when you added the provider (default `OPENAI_API_KEY`) | Fort also sets the base URL variable. |
| `azure-openai` | `AZURE_OPENAI_API_KEY` | Fort also sets `AZURE_OPENAI_ENDPOINT`. |
| `bedrock` | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | Fort also sets the region and a CA bundle variable for botocore. The sandbox re-signs the request. |
| `vertex` | `GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN` | Your client must send it as a bearer token itself; there is no metadata-server emulation and no application default credentials. |

See the [support matrix](support-matrix.md) for what is tested.

## Calling tools

Your MCP client must speak **Streamable HTTP with JSON responses**: send a `POST` with `Content-Type: application/json` and an `Accept` header that allows `application/json`. Send `MCP-Protocol-Version` on every request, with `2025-03-26`, `2025-06-18` or `2025-11-25`. The gate answers an unsupported or malformed version with a denial.

Three rules keep your agent out of trouble:

1. **Build a call once and send the same bytes on every retry.** The ask-and-approve flow matches the call, not the request. The same tool and the same arguments are the same call. The JSON-RPC `id`, whitespace, key order and `params._meta` may change between tries, and they do not matter.
2. **Open a new connection after a 403.** The sandbox closes the connection after every 403 denial (`Connection: close`). Keep your `Mcp-Session-Id`, if the tool server gave you one, and reconnect. The handshake answers described below are not 403s and do not close the connection.
3. **Expect the sandbox to refuse some tools before the gate.** Its prefilter lets through only the methods your policy allows and the tools that an allow or ask rule names and the server declares, and it blocks a tool that a deny rule with no `when` names. A call to any other tool, or to a server the agent has no `tool_access` entry for, never reaches the gate; the sandbox answers it with `policy_denied`, with no `arc_deny_` code, and the gate records nothing.

## What your agent sees

### Allowed

The call reaches the tool server and its answer comes back as the tool server sent it, normally a JSON-RPC result. If the relay cannot finish a call the gate allowed, you get an HTTP error from the relay instead, with no `arc_` code (see the end of this section).

### Asked or denied

The gate refuses the call with an HTTP 403 and a JSON body (shape from OpenShell; some fields trimmed):

```json
{
  "error": "middleware_denied",
  "detail": "Request rejected by configured middleware",
  "middleware": "fort",
  "reason_code": "arc_ask_01jbb3x7k2m9q4r8s6t0v1w2y3",
  "method": "POST",
  "path": "/tools/docs-tools/mcp"
}
```

Treat a 403 with `"error": "middleware_denied"` on a `tools/call` as the **outcome of the call**, not as a broken connection. The field to read is `reason_code`. Claude Code passes the whole body to the model as the tool error, so the model sees the code and treats it as a policy block. Other MCP libraries raise an HTTP error. Catch it and read the body.

The first part of the code says what to do next:

| Code starts with | Means | Your agent should |
|---|---|---|
| `arc_ask_` | A person has been asked. The rest of the code is the approval id. | Tell the operator, then retry the identical call (see below). |
| `arc_deny_declined_` | A person said no to this exact call. | Not retry it. Choose another plan. |
| `arc_deny_` | Policy or protocol refused the call. | Not retry it unchanged. |
| `arc_stop_` | The agent, or every agent, is stopped. | Stop work. |
| `arc_fail_` | Fort could not decide. | Retry later with backoff. |

### The codes you will meet

| Code | When |
|---|---|
| `arc_ask_<approval id>` | A rule says `ask` and no grant covers the call. The approval id is a lowercase ULID. |
| `arc_deny_<reason>` | A deny rule with a `when` matched a call that reached the gate. `<reason>` is the `reason` slug you wrote in the rule. A deny rule with no `when` is enforced by the sandbox as `policy_denied` instead. |
| `arc_deny_no_matching_rule` | An allow or ask rule names the tool, but none matched this call. The default is deny. |
| `arc_deny_unknown_tool` | The tool is not declared for this server. The sandbox normally refuses such a call first (`policy_denied`), so you rarely see this. |
| `arc_deny_method_not_allowed` | An MCP method outside the allowed list. |
| `arc_deny_transport_not_allowed` | A GET stream, a session DELETE, or a client response that policy disables. |
| `arc_deny_approval_cap`, `arc_deny_approval_rate` | Too many approvals are already pending for this agent, or they are opening too fast. |
| `arc_deny_sandbox_unknown`, `arc_deny_sandbox_mismatch`, `arc_deny_entry_config` | The call did not come from a sandbox Fort recognises. You rarely see these in a healthy install. |
| `arc_deny_target_unknown`, `arc_deny_server_unknown` | The address is not the relay, or the path does not name a server this agent may use (one with no `tool_access` entry gets `policy_denied` from the sandbox first). |
| `arc_deny_http_method`, `arc_deny_mcp_query`, `arc_deny_mcp_content_type`, `arc_deny_mcp_too_large`, `arc_deny_mcp_json`, `arc_deny_mcp_duplicate_key`, `arc_deny_mcp_depth`, `arc_deny_mcp_number_range`, `arc_deny_mcp_jsonrpc`, `arc_deny_mcp_batch`, `arc_deny_mcp_version`, `arc_deny_mcp_tool_call` | The request is malformed in some way its name describes: a query string, a body that is too large or not JSON, a duplicate key, a number over 2^53-1, a bad batch, a bad version header. Fix the client. |
| `arc_deny_header_abuse` | More than 63 different `x-fort-` headers. |
| `arc_stop_agent`, `arc_stop_all` | The agent is stopped, or every agent is. |
| `arc_fail_timeout`, `arc_fail_overloaded`, `arc_fail_draining` | The decision took too long, Fort was full, or the daemon is shutting down. These stay a plain 403 even on a handshake request. |
| `arc_fail_ledger_backpressure`, `arc_fail_ledger_unavailable`, `arc_fail_ledger_disk` | Fort could not record the decision, so it refused the call. A low disk is the usual cause of `arc_fail_ledger_disk`. |
| `arc_fail_policy_unloaded`, `arc_fail_policy_unavailable`, `arc_fail_policy_eval`, `arc_fail_store`, `arc_fail_internal` | Nothing is applied yet, or Fort hit an error it will not guess its way out of. |

Some further codes exist for features after v0 and are reserved. Fort never turns an error into an allow: if it cannot decide, it refuses. Normally the agent gets an `arc_fail_` code; if the sandbox cannot reach Fort's gate at all, it answers a 403 `middleware_failed` instead, with no `reason_code`. With `fortd` stopped the agent sees a connection reset instead of an HTTP answer, and for about 5 seconds after `fortd` restarts a tool call is refused with a 401 `relay_attest_stale`. Treat all three as "try again later"; none of them reaches the tool server ([Operations](operations.md#fortd-is-down)).

With the example policy from [Policy reference](policy-reference.md), a `delete_page` call in the space `drafts` is an ask. In the space `policies` it is `arc_deny_protected_space`, the reason slug of the `protected` rule. In any other space it is `arc_deny_no_matching_rule`. A call to a tool the server never declared is stopped by the sandbox before the gate.

### Handshake answers differ

Claude Code treats a 403 on `initialize` as "this server needs OAuth", writes that into `~/.claude/mcp-needs-auth-cache.json`, and keeps the tool unavailable in later runs. To avoid that, when the gate refuses a request that holds only `initialize`, `notifications/initialized` and `tools/list` messages (a single message, or a batch of them), Fort answers it through the relay instead of with a 403, for most reasons:

- A request with at least one request id gets HTTP 200 and a JSON-RPC error for each id (an array for a batch):

  ```json
  {"jsonrpc":"2.0","id":1,"error":{"code":-32050,"message":"Fort Warden: <short text> (<reason code>)","data":{"reason_code":"<reason code>"}}}
  ```

- A request that holds only notifications (such as `notifications/initialized`) gets HTTP 202 Accepted with an **empty body**. Do not parse it as JSON.

`-32050` is Fort's own code. Read `data.reason_code` and treat it as above. A stop means stop; `arc_fail_` means reconnect with backoff; other `arc_deny_` codes on a handshake mean the agent is misconfigured. What your client does with such an error varies. Claude Code marks the server as failed for that run and does not retry `initialize`, so a short outage during start-up costs the tool until the next run.

**These handshake refusals still arrive as a plain HTTP error, usually 403, and can make Claude Code cache "needs OAuth":**

- `arc_fail_timeout`, `arc_fail_overloaded` and `arc_fail_draining`, so a busy or shutting-down Fort can still 403 an `initialize`;
- `arc_deny_target_unknown`, `arc_deny_entry_config` and `arc_deny_mcp_query` (a query string), an unroutable path, a body that does not parse, a GET receive stream or a session DELETE, and `arc_deny_header_abuse`;
- a failure of the gate itself (`middleware_failed`) and the sandbox's own `policy_denied`;
- the relay's own answers, which carry `{"error":"relay_…","relay":"fort"}` and no `reason_code`: `401` for a bad or stale attestation (`relay_attest_*`, for example after a clock jump), and `400`, `403`, `404`, `405`, `413`, `502`, `503` (including a tool server that is not ready, `relay_tool_not_ready`) or `504`, mostly after the gate allowed the call. A request that stalls before the relay has read it gets an empty `408` and the connection closes.

If Claude Code caches a failed sign-in, delete `~/.claude/mcp-needs-auth-cache.json`. Retry these transient failures with backoff.

## Waiting for an approval

An `arc_ask_` answer means a person has been asked and the call has **not** run. The approval is visible in Slack and in `fort approval list`; see [Approvals](approvals.md).

1. Log the approval id so the operator can find it.
2. Retry the identical call with growing delays: 15 seconds, 30 seconds, 60 seconds, then every 60 seconds until the approval expires (15 minutes by default, or the rule's `expiry`).
3. While the approval is pending, every retry returns the same `arc_ask_` code and opens nothing new.
4. After approval, the next retry runs the call once. A grant for `once` is used up by that retry. A grant for the rest of the run (when the rule allows it and the approver chose it) covers repeats of the same call.

What a retry returns depends on what happened to the approval:

| What happened | The retry returns |
|---|---|
| Still pending, including a two-person approval with one approve recorded | The same `arc_ask_<id>`. |
| Approved | The call is allowed. |
| Approved, but the grant is spent or expired | A new approval opens: `arc_ask_<new id>`. |
| A person denied it | `arc_deny_declined_<id>` for the cooldown (15 minutes by default). After that, a retry opens a new approval. |
| It expired | A new approval opens, with a different id. Report "expired" instead of waiting again. |
| The agent or all agents were stopped | `arc_stop_agent` or `arc_stop_all`. |
| The agent was redeployed (a new generation) | The old approval no longer counts and a retry asks again. |
| The policy changed | The retry is judged under the new policy: its deny, its allow, or a fresh ask. |

A grant belongs to one agent, one generation and one exact call. Another agent, or the same agent after a redeploy, cannot use it.

Here is the loop in outline. It is a sketch, not a library:

```python
body = encode_call(tool, arguments)          # build once, reuse the bytes
resp = post(body)
if resp.reason_code.startswith("arc_ask_"):
    approval = resp.reason_code
    for delay in backoff(15, 30, 60, then=60, until=approval_deadline):
        sleep(delay)
        resp = post(body)                    # fresh JSON-RPC id is fine
        if resp.reason_code == approval:
            continue                         # still pending
        break                                # decided, or a new approval id: expired
```

## Models

When a model call is blocked, the provider host is not declared for this agent, or the program is not in `binaries`. The sandbox refuses it, the agent sees a network error or an HTTP 403, and the ledger has a denied network event in the agent's stream. If the agent sends its placeholder to a host the credential is not bound to (a wrong base URL), the answer is `403 credential_endpoint_mismatch`. Fort does not retry that; fix the URL.

Errors from the provider itself (401, 429, 5xx) are not Fort's. Fort does not read, change or count prompts, and it records no model names or token counts.

## Check it worked

Run your agent, make it call one allowed tool and one tool you expect to be denied, then look at what Fort recorded:

```bash
fort explain agent <project>/<agent>
fort ledger query --agent <project>/<agent> --kind tool_call_decided --limit 10
fort ledger query --agent <project>/<agent> --reason-code <reason-code>
```

The card tells you what should happen. The ledger shows what did, with the rule that decided each call. The card and the gate read the same compiled policy, so a difference between them is a bug to report.

## Related

- [Policy reference](policy-reference.md) for writing the rules whose `reason` slugs show up here.
- [Approvals](approvals.md) for what the person on the other side sees.
- [Trust you can check](trust.md) for the agent card and the escape test.
