# Fort design docs

One doc per component. Each is written so a coding agent can implement the component without asking a product or architecture question. Read [`../architecture.md`](../architecture.md), [`../CONTRACTS.md`](../CONTRACTS.md) and [`RESOLUTIONS.md`](RESOLUTIONS.md) first. Architecture is the summary map; each design doc owns its component's detail, CONTRACTS.md owns the rules, and RESOLUTIONS.md records how cross-doc conflicts were settled (R1–R68) and the open OWNER decisions (O1–O10).

| Doc | Component | Crates | Contract prefixes |
|---|---|---|---|
| [01](01-policy-language.md) | Policy language, compiler, Cedar model | fort-warden-policy, fort-warden-cedar | POL |
| [02](02-mcp-and-model-enforcement.md) | MCP inspection and the gate (model gate reserved) | fort-warden-inspect, fort-warden-gate, middleware shell in fort-openshell | MCP, ENF |
| [03](03-approvals-and-step-up.md) | Approvals, grants, step-up, stop switch | fort-warden-approvals | APR, STP |
| [04](04-evidence-ledger.md) | Evidence ledger, OTLP/OCSF ingest, export, verify | fort-ledger | LED |
| [05](05-identity-and-rbac.md) | OIDC, tokens, permissions, roles, bindings | fort-authn, fort-authz | AUTH, RBAC |
| [06](06-control-plane-api-and-reconciler.md) | Fort API protos, daemon composition, reconciler, Runtime adapter | fort-api, fort-reconciler, fort-openshell (client side), bins | API, RTM |
| [07](07-interceptor.md) | Gateway interceptor | interceptor shell in fort-openshell | ICP |
| [08](08-model-providers.md) | LLM provider profiles and credential registration | fort-openshell (profiles), ProviderService | PRV |
| [09](09-operator-mcp.md) | Operator MCP server | fort-operator-mcp | OPM |
| [10](10-tool-servers-and-relay.md) | Tool-server hosting and relay | fort-toolhost | TLH |
| [11](11-install-and-operations.md) | `fort up`, systemd, gateway.toml, upgrades | bins/fort, fort-openshell (rendering) | OPS |
| [12](12-threat-model.md) | Threat model | — | SEC |
| [13](13-agent-to-agent.md) | Agent-to-agent channels (built after v0) | fort-toolhost (relay), fort-warden-gate | A2A |
| [14](14-sre-reference-agent.md) | SRE reference agent and demo | examples/sre | SRE |
| [15](15-data-model-and-extensibility.md) | Consolidated schema, extensibility rules, plugin storage | fort-store | ARC (schema IDs) |
| [16](16-trust-features.md) | Agent cards (`explain agent`) and the `doctor --probe` escape test | fort-warden-policy (`card`), fort-reconciler (`probe`), fort-api, fort-operator-mcp, fort-cli, `examples/probe` | TRU |
| [17](17-operator-console.md) | Operator console: browser sign-in, sessions, gRPC-web, the web app (built in parallel with v0, M22) | fort-console, `console/` (TypeScript), bins/fortd (`wiring/console.rs`) | CON |

Doc 15 is written after 01–14 and is **authoritative for every table and column**; where a component doc's storage section differs, doc 15 wins.

## Template every doc follows

1. **Purpose and scope** — what this component does in v0, what it explicitly does not do, and which later features it must leave room for.
2. **Interfaces** — exact Rust types and traits (names, fields, error enums), protobuf messages, YAML/JSON schemas, CLI commands. Code blocks, not prose.
3. **Behaviour** — step-by-step algorithms, state machines (with every transition), ordering and concurrency rules.
4. **Failure modes** — every external failure (OpenShell down, IdP down, disk full, malformed input, timeouts) and what the component does. Default is fail closed.
5. **Configuration** — every config key with type, default and validation.
6. **Storage** — tables/columns this component owns (consistent with architecture §E), indexes, migrations.
7. **Test vectors and acceptance tests** — concrete inputs → expected outputs; which contracts each test covers.
8. **Contracts** — the IDs from `CONTRACTS.md` this doc implements, plus any **new** IDs proposed (in this doc's prefix only), written in the same format.
9. **Open items** — `[live]` (needs the M0 spike), `[decision]` (a recommended choice, decided as stated by the owner and lead sign-off; see the top of [`RESOLUTIONS.md`](RESOLUTIONS.md)), with the recommendation stated. After M0, a resolved `[live]` is removed and its result cited as "(M0: L-xx)" with the evidence under `spike/evidence/<L-id>/` ([`../spike/M0-report.md`](../spike/M0-report.md)); a `[live]` that remains carries "— M0: <status>, see M0-report".
10. **Issues for the lead** — anything in architecture.md or CONTRACTS.md that looks wrong or missing. Do not silently diverge.

## Ground rules for authors

- Facts about OpenShell come from [`../openshell-extension-points.md`](../openshell-extension-points.md) (§13 lists what M0 confirmed against a running gateway) or the v0.1.5 source; cite `path:line` for anything not already in that file. Where the spike and the source disagree, the spike result wins.
- AgentGate (a colleague's private project) is a reference for ideas only. Never copy its code or text.
- No feature outside v0 scope gets designed in detail — only its seam (trait, reserved field, reserved config key) and a pointer to the roadmap.
- Prefer boring, explicit designs. Every number (timeouts, limits, sizes) gets a default.
