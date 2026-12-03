// M22d's demo handlers (Q1, Q3): a mutable agent store whose stop, release and restart change the
// agents and push upserts into every open WatchAgents, the agent cards, and agent-scoped ledger
// reads. `?demo-user=admin` is read only here, inside src/demo (never in a production build).
import { clone, create, type MessageInitShape } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError, type HandlerContext, type ServiceImpl } from "@connectrpc/connect";

import {
  type Agent,
  AgentSchema,
  AgentService,
  AgentState,
  RestartMode,
  StopScope,
  type WatchAgentsRequest,
  type WatchAgentsResponseSchema,
} from "../gen/fort/v1/agent_service_pb.js";
import { ApprovalState } from "../gen/fort/v1/approval_service_pb.js";
import { EffectivePermissionSchema, type WhoAmIResponse, WhoAmIResponseSchema } from "../gen/fort/v1/identity_service_pb.js";
import type { PolicyService } from "../gen/fort/v1/policy_service_pb.js";
import type { Project } from "../gen/fort/v1/project_service_pb.js";
import { adminDemoUser, agentCards, agentLedgers, demoEntry } from "./seed-agents.js";
import { agentTables } from "./scenario.js";
import type { DemoSeed } from "./seed.js";

const HEARTBEAT_MS = 15_000;
const RESTART_MS = 800;

/** Rewrites `project:<name>` permission scopes to the wire form `project:<project id>`; scopes
 *  already in wire form, and `global`, pass through.
 * @public (unit-tested) */
export function wireScopes(user: WhoAmIResponse, projects: readonly Project[]): WhoAmIResponse {
  const ids = new Set(projects.map((p) => p.id));
  const byName = new Map(projects.map((p) => [p.name, p.id]));
  const out = clone(WhoAmIResponseSchema, user);
  out.effectivePermissions = user.effectivePermissions.map((e) => {
    const target = e.scope.startsWith("project:") ? e.scope.slice("project:".length) : undefined;
    const id = target === undefined || ids.has(target) ? undefined : byName.get(target);
    return create(EffectivePermissionSchema, { permission: e.permission, scope: id === undefined ? e.scope : `project:${id}` });
  });
  return out;
}

/** The demo's signed-in person: Sara by default, the admin with `?demo-user=admin`. */
export function demoUser(seed: DemoSeed): WhoAmIResponse {
  const admin = new URLSearchParams(location.search).get("demo-user") === "admin";
  return admin ? adminDemoUser(agentTables(seed)) : wireScopes(seed.whoAmI, seed.projects);
}

/** The agents of the demo, changed by its stop switch. */
export class DemoAgents {
  private readonly base = new Map<string, Agent>();
  private readonly agents = new Map<string, Agent>();
  private readonly ownStops = new Set<string>();
  private globalStop = false;
  private rev = 1;
  private readonly subs = new Set<() => void>();
  private readonly replies = new Map<string, unknown>();
  readonly cards: ReturnType<typeof agentCards>;
  readonly ledgers: ReturnType<typeof agentLedgers>;

  constructor(private readonly seed: DemoSeed, private readonly user: WhoAmIResponse) {
    for (const a of seed.agents) {
      this.base.set(a.id, a);
      this.agents.set(a.id, a);
      if (a.state === AgentState.STOPPED) this.ownStops.add(a.id);
    }
    this.cards = agentCards(seed.agents, agentTables(seed));
    this.ledgers = agentLedgers(seed.agents, Date.now(), agentTables(seed));
  }

  list(req: Pick<WatchAgentsRequest, "project" | "agentIds">): Agent[] {
    return [...this.agents.values()].filter(
      (a) => (req.project === "" || a.projectName === req.project || a.projectId === req.project) && (req.agentIds.length === 0 || req.agentIds.includes(a.id)),
    );
  }

  get(id: string): Agent {
    const agent = this.agents.get(id);
    if (agent === undefined) throw new ConnectError("agent not found", Code.NotFound);
    return agent;
  }

  /** Throws PERMISSION_DENIED unless the demo user holds `permission` here or globally. */
  check(permission: string, projectId?: string): void {
    const ok = this.user.effectivePermissions.some(
      (e) => e.permission === permission && (e.scope === "global" || (projectId !== undefined && e.scope === `project:${projectId}`)),
    );
    if (!ok) throw new ConnectError(`missing ${permission}`, Code.PermissionDenied);
  }

  /** The answer to `requestId`, computed once (API-007). */
  once<T>(requestId: string, run: () => T): T {
    if (requestId !== "" && this.replies.has(requestId)) return this.replies.get(requestId) as T;
    const reply = run();
    if (requestId !== "") this.replies.set(requestId, reply);
    return reply;
  }

  subscribe(listener: () => void): () => void {
    this.subs.add(listener);
    return () => { this.subs.delete(listener); };
  }

  get revision(): number {
    return this.rev;
  }

  private put(agent: Agent): Agent {
    this.agents.set(agent.id, agent);
    this.rev += 1;
    for (const listener of this.subs) listener();
    return agent;
  }

  private log(agent: Agent, kind: string, payload: Record<string, unknown>): void {
    const entries = this.ledgers.get(agent.id) ?? [];
    const actor = { kind: "principal", principal_id: this.user.principal?.id ?? "", via: "oidc" };
    entries.push(demoEntry(agent, 4_000 + entries.length, Date.now(), kind, { actor, payload }));
    this.ledgers.set(agent.id, entries);
  }

  /** Re-derives one agent's state from the stops. */
  private settle(id: string): Agent {
    const now = Date.now();
    const current = this.get(id);
    const base = this.base.get(id) ?? current;
    const stopped = this.globalStop || this.ownStops.has(id);
    const scope = this.globalStop ? StopScope.ALL : stopped ? StopScope.AGENT : StopScope.UNSPECIFIED;
    if (stopped) {
      if (current.state === AgentState.STOPPED && current.stopScope === scope) return current;
      return this.put(create(AgentSchema, { ...current, state: AgentState.STOPPED, stopScope: scope, stateReason: "stopped_by_operator", sandboxId: "", stateTime: timestampFromMs(now) }));
    }
    if (current.state !== AgentState.STOPPED) return current;
    const back = base.state === AgentState.STOPPED ? AgentState.RUNNING : base.state;
    return this.put(create(AgentSchema, { ...base, generation: current.generation, sandboxName: current.sandboxName, state: back, stopScope: StopScope.UNSPECIFIED, stateReason: back === base.state ? base.stateReason : "", stateTime: timestampFromMs(now) }));
  }

  stopAgent(id: string, reason: string): Agent {
    const agent = this.get(id);
    this.check("agents:stop", agent.projectId);
    this.ownStops.add(id);
    this.refuse((a) => a.agentId === id, "agent_stopped");
    this.log(agent, "stop_applied", { stop_id: `stp_demo_${String(this.rev)}`, scope: "agent", target: id, via: "api", reason });
    return this.settle(id);
  }

  /** Returns how many agents it covers and how many approvals it refused. */
  stopAll(reason: string): { affected: number; refused: number } {
    this.check("agents:stop");
    this.globalStop = true;
    const refused = this.refuse(() => true, "global_stop");
    for (const a of this.agents.values()) {
      this.log(a, "stop_applied", { stop_id: `stp_demo_all_${String(this.rev)}`, scope: "all", target: "*", via: "api", reason });
    }
    for (const id of [...this.agents.keys()]) this.settle(id);
    return { affected: this.agents.size, refused };
  }

  releaseAgent(id: string, reason: string): number {
    this.check("system:admin");
    const agent = this.get(id);
    if (!this.ownStops.delete(id)) return 0;
    this.log(agent, "stop_released", { scope: "agent", target: id, reason });
    this.settle(id);
    return 1;
  }

  releaseAll(reason: string): number {
    this.check("system:admin");
    if (!this.globalStop) return 0;
    this.globalStop = false;
    for (const a of this.agents.values()) this.log(a, "stop_released", { scope: "all", target: "*", reason });
    for (const id of [...this.agents.keys()]) this.settle(id);
    return 1;
  }

  restart(id: string, mode: RestartMode): Agent {
    const agent = this.get(id);
    this.check("agents:restart", agent.projectId);
    if (agent.state === AgentState.STOPPED) throw new ConnectError("the agent is stopped; release it first", Code.FailedPrecondition);
    const recreate = mode !== RestartMode.IN_PLACE;
    const generation = recreate ? agent.generation + 1n : agent.generation;
    this.log(agent, "agent_restarted", { mode: recreate ? "recreate" : "in_place" });
    const restarting = this.put(create(AgentSchema, { ...agent, state: AgentState.RESTARTING, stateReason: "", stateTime: timestampFromMs(Date.now()) }));
    setTimeout(() => {
      const now = this.get(id);
      if (now.state !== AgentState.RESTARTING) return;
      this.put(create(AgentSchema, {
        ...now,
        state: AgentState.RUNNING,
        generation,
        restartCount: 0,
        sandboxId: `sbx_${now.name}_${generation.toString()}`,
        sandboxName: `fort-${now.projectName}-${now.name}-g${generation.toString()}`,
        stateTime: timestampFromMs(Date.now()),
      }));
    }, RESTART_MS);
    return restarting;
  }

  /** A stop refuses the pending approvals it covers (design/03): their state changes in place, on
   *  the seed's own approval objects, which the demo's ApprovalService reads. M22e's demo
   *  approvals must keep reading these same objects. Each approval is refused once. */
  private refuse(covers: (a: DemoSeed["approvals"][number]) => boolean, cause: string): number {
    let refused = 0;
    for (const a of this.seed.approvals) {
      if (a.state !== ApprovalState.PENDING || !covers(a)) continue;
      a.state = ApprovalState.REFUSED;
      a.refusalReason = cause;
      a.decidedTime = timestampFromMs(Date.now());
      refused += 1;
    }
    this.seed.stats.approvalsPending = Math.max(0, this.seed.stats.approvalsPending - refused);
    return refused;
  }
}

/** Read through a call: the signal changes while the generator awaits. */
const aborted = (signal: AbortSignal) => signal.aborted;

/** Waits for a change, a heartbeat interval or cancellation. */
function wait(store: DemoAgents, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const done = () => { clearTimeout(timer); unsubscribe(); resolve(); };
    const timer = setTimeout(done, HEARTBEAT_MS);
    const unsubscribe = store.subscribe(done);
    signal.addEventListener("abort", done, { once: true });
  });
}

/** WatchAgents: the snapshot, then the agents that changed, then heartbeats. */
async function* watch(store: DemoAgents, req: WatchAgentsRequest, ctx: HandlerContext): AsyncGenerator<MessageInitShape<typeof WatchAgentsResponseSchema>> {
  const token = () => `demo.${String(store.revision)}`;
  let seen = new Map(store.list(req).map((a) => [a.id, a]));
  for (const agent of seen.values()) yield { resumeToken: token(), event: { case: "upsert", value: agent } };
  yield { resumeToken: token(), event: { case: "snapshotEnd", value: {} } };
  while (!ctx.signal.aborted) {
    const before = store.revision;
    await wait(store, ctx.signal);
    if (aborted(ctx.signal)) return;
    if (store.revision === before) {
      yield { resumeToken: token(), event: { case: "heartbeat", value: {} } };
      continue;
    }
    const next = new Map(store.list(req).map((a) => [a.id, a]));
    for (const agent of next.values()) {
      if (seen.get(agent.id) !== agent) yield { resumeToken: token(), event: { case: "upsert", value: agent } };
    }
    seen = next;
  }
}

/** The AgentService of the demo. */
export function agentHandlers(store: DemoAgents): Partial<ServiceImpl<typeof AgentService>> {
  return {
    listAgents: (req) => ({ agents: store.list({ project: req.project, agentIds: [] }) }),
    getAgent: (req) => ({ agent: store.get(req.agentId) }),
    watchAgents: (req, ctx) => watch(store, req, ctx),
    stopAgent: (req) => store.once(req.requestId, () => ({ agent: store.stopAgent(req.agentId, req.reason), runtimeStopPending: false })),
    stopAll: (req) =>
      store.once(req.requestId, () => {
        const { affected, refused } = store.stopAll(req.reason);
        return { stopId: "stp_demo_all", affectedAgents: affected, approvalsRefused: refused, persisted: true };
      }),
    releaseAgent: (req) => store.once(req.requestId, () => ({ released: store.releaseAgent(req.agentId, req.reason) })),
    releaseAll: (req) => store.once(req.requestId, () => ({ released: store.releaseAll(req.reason) })),
    restartAgent: (req) => store.once(req.requestId, () => ({ agent: store.restart(req.agentId, req.mode) })),
  };
}

/** PolicyService.explainAgent from the seed's cards (Q3). */
export function policyAgentHandlers(store: DemoAgents): Pick<ServiceImpl<typeof PolicyService>, "explainAgent"> {
  return {
    explainAgent: (req) => {
      const card = store.cards.get(req.agentId);
      if (card === undefined) throw new ConnectError("agent not found", Code.NotFound);
      return { card, text: "", generatedTime: timestampFromMs(Date.now()) };
    },
  };
}
