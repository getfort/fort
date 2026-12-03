import { lifetime, session as fixtureSession } from "./session_fortd.js";
// A small fake fortd for M22d's page and stop-switch tests: every service the three pages and the
// stop dialog call, each overridable per test.
import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import type { ServiceImpl, Transport } from "@connectrpc/connect";
import { configure, fireEvent, render, screen } from "@testing-library/react";
import { createMemoryRouter } from "react-router";

import { fakeTransport } from "../../src/api/fake.js";
import { type Agent, AgentSchema, AgentService, AgentState } from "../../src/gen/fort/v1/agent_service_pb.js";
import { ApprovalService } from "../../src/gen/fort/v1/approval_service_pb.js";
import { IdentityService } from "../../src/gen/fort/v1/identity_service_pb.js";
import { LedgerService } from "../../src/gen/fort/v1/ledger_service_pb.js";
import { PolicyService } from "../../src/gen/fort/v1/policy_service_pb.js";
import { ProjectService } from "../../src/gen/fort/v1/project_service_pb.js";
import { SystemService } from "../../src/gen/fort/v1/system_service_pb.js";
import { App } from "../../src/shell/App.js";

// Pages load lazily; on a busy machine the first page can take more than the default second.
configure({ asyncUtilTimeout: 5_000 });

const SESSION = { ...fixtureSession(), principalDisplay: "Tess Ward", expiresAtMs: Date.now() + 3_600_000, idleExpiresAtMs: Date.now() + 1_800_000, csrfToken: "t", environmentName: "staging-2" };

/** An agent of project `ops` (id `prj_ops`), running unless `fields` say otherwise. */
export function agent(name: string, fields: MessageInitShape<typeof AgentSchema> = {}): Agent {
  return create(AgentSchema, {
    id: `agt_${name}`,
    projectId: "prj_ops",
    projectName: "ops",
    name,
    generation: 4n,
    state: AgentState.RUNNING,
    stateTime: timestampFromMs(Date.now() - 3_600_000),
    ...fields,
  });
}

/** Resolves when `signal` aborts. */
export function idle(signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) resolve();
    else signal.addEventListener("abort", () => { resolve(); }, { once: true });
  });
}

/** What a test can override. */
export interface FakeFort {
  readonly agents?: readonly Agent[];
  /** `[permission, scope]` pairs, scopes in wire form. */
  readonly permissions?: readonly (readonly [string, string])[];
  readonly agentService?: Partial<ServiceImpl<typeof AgentService>>;
  readonly approvalService?: Partial<ServiceImpl<typeof ApprovalService>>;
  readonly policyService?: Partial<ServiceImpl<typeof PolicyService>>;
  readonly ledgerService?: Partial<ServiceImpl<typeof LedgerService>>;
  readonly systemService?: Partial<ServiceImpl<typeof SystemService>>;
  readonly projectService?: Partial<ServiceImpl<typeof ProjectService>>;
}

/** The fake transport. */
export function fakeFort(o: FakeFort = {}): Transport {
  const agents = o.agents ?? [];
  return fakeTransport((router) => {
    router.service(SystemService, {
      health: () => ({ version: "0.1.0" }),
      getRuntimeInfo: () => ({ connected: true, governed: true }),
      getStats: () => ({}),
      ...o.systemService,
    });
    router.service(IdentityService, {
      whoAmI: () => ({ principal: { display: "Tess Ward" }, effectivePermissions: (o.permissions ?? []).map(([permission, scope]) => ({ permission, scope })) }),
    });
    router.service(AgentService, {
      listAgents: () => ({ agents: [...agents] }),
      async *watchAgents(_req, ctx) {
        for (const a of agents) yield { resumeToken: "r.1", event: { case: "upsert", value: a } };
        yield { resumeToken: "r.1", event: { case: "snapshotEnd", value: {} } };
        await idle(ctx.signal);
      },
      ...o.agentService,
    });
    router.service(ApprovalService, { listApprovals: () => ({ approvals: [] }), ...o.approvalService });
    router.service(ProjectService, { listProjects: () => ({ projects: [{ id: "prj_ops", name: "ops" }] }), ...o.projectService });
    router.service(PolicyService, { getActiveBundle: () => ({ bundleHash: "ab".repeat(32) }), explainAgent: () => ({ card: {} }), ...o.policyService });
    router.service(LedgerService, { listStreams: () => ({ streams: [] }), queryLedger: () => ({ entries: [] }), ...o.ledgerService });
  });
}

/** The console at `path` over `transport`. */
export function renderAt(path: string, transport: Transport) {
  return render(
    <App transport={transport} session={SESSION} lifetime={lifetime(SESSION)} routerFactory={(routes) => createMemoryRouter(routes, { initialEntries: [path] })} />,
  );
}

/** Types into the text field whose label starts with `label`. */
export function typeInto(label: RegExp, value: string): void {
  fireEvent.change(screen.getByRole("textbox", { name: label }), { target: { value } });
}
