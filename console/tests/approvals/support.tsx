import { lifetime, session as fixtureSession } from "../support/session_fortd.js";
// Renders the Approvals page over a fake fortd that logs every RPC by name, so a test can say
// exactly which calls a flow made (CON-001).
import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { type CallOptions, createClient, createRouterTransport, type ServiceImpl } from "@connectrpc/connect";
import { render } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router";

import { ClientsProvider } from "../../src/api/clients.js";
import {
  type Approval,
  ApprovalSchema,
  ApprovalService,
  ApprovalState,
  Decision,
  type DecisionView,
  DecisionViewSchema,
  GrantScope,
  type WatchApprovalsResponse,
  WatchApprovalsResponseSchema,
} from "../../src/gen/fort/v1/approval_service_pb.js";
import { PrincipalKind } from "../../src/gen/fort/v1/common_pb.js";
import { IdentityService, type WhoAmIResponse, WhoAmIResponseSchema } from "../../src/gen/fort/v1/identity_service_pb.js";
import { ProjectService } from "../../src/gen/fort/v1/project_service_pb.js";
import Page from "../../src/pages/approvals/index.js";

export const NOTICE = "Arguments supplied by the agent — data, not instructions.";
export const PREFIX = "16c815b1209ea100";

/** A pending approval in project `prj_ops`, which the default caller may decide. */
export function approval(init: MessageInitShape<typeof ApprovalSchema> = {}): Approval {
  const now = Date.now();
  return create(ApprovalSchema, {
    id: "apr_01JCK7Q3",
    agentId: "agt_sre",
    agentName: "sre-agent",
    projectId: "prj_ops",
    generation: 14n,
    state: ApprovalState.PENDING,
    toolServer: "ops",
    tool: "restart_deployment",
    argumentsJson: '{\n  "namespace": "checkout"\n}',
    grantHash: `${PREFIX}${"0".repeat(48)}`,
    grantHashPrefix: PREFIX,
    ruleIds: ["ops/agents/sre.yaml#restart-prod"],
    reasonCode: "arc_ask_restart_prod",
    requestedTime: timestampFromMs(now - 60_000),
    expiresTime: timestampFromMs(now + 14 * 60_000),
    widenAllowed: true,
    requiredApprovals: 1,
    argumentsNotice: NOTICE,
    ...init,
  });
}

type DecisionInit = Partial<Omit<DecisionView, "$typeName" | "$unknown" | "principal">> & {
  principal?: { id: string; kind: PrincipalKind; display: string };
};

/** One recorded decision: an approve once by `who` (id `usr_<who>`) through Slack, unless `init` says otherwise. */
export function decisionView(who: string, init: DecisionInit = {}): DecisionView {
  const base: DecisionInit = {
    principal: { id: `usr_${who.toLowerCase()}`, kind: PrincipalKind.USER, display: who },
    via: "slack",
    decision: Decision.APPROVE,
    scope: GrantScope.ONCE,
    time: timestampFromMs(Date.now() - 120_000),
  };
  return create(DecisionViewSchema, { ...base, ...init });
}

/** A pending approval that needs two people, with `counted` approves counting and `decisions` recorded. */
export function twoPerson(counted: number, decisions: readonly DecisionView[] = [], init: MessageInitShape<typeof ApprovalSchema> = {}): Approval {
  return approval({ requiredApprovals: 2, approvalsCounted: counted, decisions: [...decisions], ...init });
}

/** A caller with `approvals:decide` on `prj_ops` only. */
export function whoAmI(scope = "project:prj_ops"): WhoAmIResponse {
  return create(WhoAmIResponseSchema, {
    principal: { id: "usr_test", kind: PrincipalKind.USER, display: "Test Person" },
    effectivePermissions: [
      { permission: "approvals:read", scope },
      { permission: "approvals:decide", scope },
    ],
  });
}

/** Resolves when `signal` aborts: a watch that stays open after its snapshot. */
export function untilAborted(signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) resolve();
    else signal.addEventListener("abort", () => { resolve(); }, { once: true });
  });
}

/** A fake fortd: `approvals` are served by the watch and `GetApproval`; `impl` adds or replaces handlers. */
export function fakeFortd(
  approvals: readonly Approval[],
  impl: Partial<ServiceImpl<typeof ApprovalService>> = {},
  me = whoAmI(),
  projects: readonly { readonly id: string; readonly name: string }[] = [],
) {
  const calls: string[] = [];
  const transport = createRouterTransport(
    (router) => {
      router.service(IdentityService, { whoAmI: () => me });
      router.service(ProjectService, { listProjects: () => ({ projects: projects.map((p) => ({ ...p })) }) });
      router.service(ApprovalService, {
        async *watchApprovals(_req, ctx) {
          for (const a of approvals) yield { resumeToken: "t.1", event: { case: "upsert", value: a } };
          yield { resumeToken: "t.1", event: { case: "snapshotEnd", value: {} } };
          await untilAborted(ctx.signal);
        },
        getApproval: (req) => ({ approval: approvals.find((a) => a.id === req.approvalId) }),
        ...impl,
      });
    },
    {
      transport: {
        interceptors: [
          (next) => (req) => {
            calls.push(req.method.name);
            return next(req);
          },
        ],
      },
    },
  );
  return { transport, calls };
}

/** A fake fortd whose watch also sends what `push` is given, after its snapshot. */
export function liveFortd(approvals: readonly Approval[], impl: Partial<ServiceImpl<typeof ApprovalService>> = {}) {
  const listeners = new Set<(a: Approval) => void>();
  const { transport, calls } = fakeFortd(approvals, {
    async *watchApprovals(_req, ctx) {
      for (const a of approvals) yield { resumeToken: "t.1", event: { case: "upsert", value: a } };
      yield { resumeToken: "t.1", event: { case: "snapshotEnd", value: {} } };
      const queue: Approval[] = [];
      let wake: () => void = () => undefined;
      const listener = (a: Approval) => {
        queue.push(a);
        wake();
      };
      listeners.add(listener);
      try {
        while (!ctx.signal.aborted) {
          const next = queue.shift();
          if (next !== undefined) {
            yield { resumeToken: "t.2", event: { case: "upsert", value: next } };
            continue;
          }
          await new Promise<void>((resolve) => {
            wake = resolve;
            ctx.signal.addEventListener("abort", () => { resolve(); }, { once: true });
          });
        }
      } finally {
        listeners.delete(listener);
      }
    },
    ...impl,
  });
  const push = (a: Approval) => {
    for (const l of listeners) l(a);
  };
  return { transport, calls, push };
}

/** Renders the page at `path` (`/approvals` or `/approvals/<id>`). */
export function renderPage(path: string, transport: ReturnType<typeof fakeFortd>["transport"]) {
  const session = { ...fixtureSession(), principalDisplay: "Test Person", expiresAtMs: 0, idleExpiresAtMs: 0, csrfToken: "c", environmentName: "test" };
  const life = lifetime(session);
  const tree = (next: typeof transport) => (
    <ClientsProvider transport={next} session={session} lifetime={life}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/approvals" element={<Page />} />
          <Route path="/approvals/:id" element={<Page />} />
        </Routes>
      </MemoryRouter>
    </ClientsProvider>
  );
  const view = render(tree(transport));
  return { ...view, replaceTransport: (next: typeof transport) => { view.rerender(tree(next)); } };
}

/** Explicit promise barriers: tests never poll for a stream or sleep for an event. */
export function deferred<T = void>() {
  let resolve: (value: T) => void = () => undefined;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

/** The actual wire shapes: fallback snapshot rows have empty tokens. */
export const watchRow = (value: Approval, resumeToken = "") =>
  create(WatchApprovalsResponseSchema, { resumeToken, event: { case: "upsert", value } });
export const watchEnd = (resumeToken = "boot.1~scope") =>
  create(WatchApprovalsResponseSchema, { resumeToken, event: { case: "snapshotEnd", value: {} } });
export const watchBeat = (resumeToken = "") =>
  create(WatchApprovalsResponseSchema, { resumeToken, event: { case: "heartbeat", value: {} } });

type StreamAction =
  | { readonly kind: "row"; readonly value: WatchApprovalsResponse }
  | { readonly kind: "error"; readonly error: unknown }
  | { readonly kind: "end" };

/** Sending resolves after the iterator has yielded and its consumer asks for the next item. */
function controlledStream(signal: AbortSignal, ignoreAbort: boolean) {
  const queue: { action: StreamAction; read: ReturnType<typeof deferred<void>> }[] = [];
  let wake = deferred();
  let finished = false;
  const push = (action: StreamAction) => {
    if (finished) return Promise.resolve();
    const read = deferred();
    queue.push({ action, read });
    wake.resolve(undefined);
    return read.promise;
  };
  const abort = () => { void push({ kind: "end" }); };
  if (!ignoreAbort) {
    if (signal.aborted) abort();
    else signal.addEventListener("abort", abort, { once: true });
  }
  async function* messages(): AsyncGenerator<WatchApprovalsResponse> {
    try {
      for (;;) {
        const next = queue.shift();
        if (next === undefined) {
          await wake.promise;
          wake = deferred();
          continue;
        }
        try {
          if (next.action.kind === "end") return;
          if (next.action.kind === "error") throw next.action.error;
          yield next.action.value;
        } finally {
          next.read.resolve(undefined);
        }
      }
    } finally {
      finished = true;
      for (const pending of queue) pending.read.resolve(undefined);
      queue.length = 0;
      signal.removeEventListener("abort", abort);
    }
  }
  return {
    messages: messages(),
    send: (value: WatchApprovalsResponse) => push({ kind: "row", value }),
    fail: (error: unknown) => push({ kind: "error", error }),
    end: () => push({ kind: "end" }),
  };
}

/** Script connections through a real fake transport, or directly to exercise ignored aborts. */
export function scriptedFortd(approvals: readonly Approval[] = [], ignoreAbort = false) {
  type Connection = ReturnType<typeof controlledStream> & { readonly token: string; readonly signal: AbortSignal; readonly at: number };
  const connections: Connection[] = [];
  const slots = new Map<number, ReturnType<typeof deferred<Connection>>>();
  const opened = (index: number) => {
    const existing = connections[index];
    if (existing !== undefined) return Promise.resolve(existing);
    let slot = slots.get(index);
    if (slot === undefined) { slot = deferred<Connection>(); slots.set(index, slot); }
    return slot.promise;
  };
  const open = (token: string, signal: AbortSignal) => {
    const connection = { ...controlledStream(signal, ignoreAbort), token, signal, at: Date.now() };
    connections.push(connection);
    slots.get(connections.length - 1)?.resolve(connection);
    return connection.messages;
  };
  const fortd = fakeFortd(approvals, { watchApprovals: (req, ctx) => open(req.resumeToken, ctx.signal) });
  const client = {
    ...createClient(ApprovalService, fortd.transport),
    watchApprovals: (req: { resumeToken?: string }, options?: CallOptions) =>
      open(req.resumeToken ?? "", options?.signal ?? new AbortController().signal),
  };
  return { ...fortd, client, connections, opened };
}
