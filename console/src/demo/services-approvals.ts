// The demo's ApprovalService (card M22e; coordinator decision on PR #177). It plays fortd's part
// of a step-up: about six seconds after BeginDecision it completes the challenge by itself, as if
// the person had confirmed at the IdP. That exists only here, in the demo, which a production
// build drops; the page itself can never complete a decision (CON-001).
import { create } from "@bufbuild/protobuf";
import { durationFromMs, timestampFromMs, timestampMs } from "@bufbuild/protobuf/wkt";
import { Code, type ConnectRouter, ConnectError } from "@connectrpc/connect";

import {
  type Approval,
  ApprovalSchema,
  DecisionViewSchema,
  ApprovalService,
  ApprovalState,
  ChallengeState,
  Decision,
  GrantScope,
} from "../gen/fort/v1/approval_service_pb.js";
import { type PrincipalRef, PrincipalRefSchema } from "../gen/fort/v1/common_pb.js";
import { displayOf } from "./seed-approvals.js";
import { approvalTables } from "./scenario.js";
import type { WhoAmIResponse } from "../gen/fort/v1/identity_service_pb.js";
import type { DemoSeed } from "./seed.js";

/** How long the demo's "person at the IdP" takes to confirm. @internal (tests) */
export const DEMO_CONFIRM_MS = 6_000;
const USER_CODE = "DEMO-7Q4K";
const LONG_POLL_CAP_MS = 25_000;
/** How soon a watch sees a change another demo handler made in place. */
const WATCH_POLL_MS = 1_000;

interface Challenge {
  readonly id: string;
  readonly approvalId: string;
  readonly decision: Decision;
  readonly scope: GrantScope;
  readonly comment: string;
  state: ChallengeState;
  failure: string;
  readonly settled: Promise<void>;
  settle: () => void;
  timer: ReturnType<typeof setTimeout> | undefined;
}

/** Resolves after `ms`, or early when `signal` aborts or `also` settles. */
function wait(ms: number, signal: AbortSignal, also: Promise<void>): Promise<void> {
  return Promise.race([
    also,
    new Promise<void>((resolve) => {
      const t = setTimeout(resolve, ms);
      signal.addEventListener("abort", () => { clearTimeout(t); resolve(); }, { once: true });
    }),
  ]);
}

/** Registers the demo ApprovalService on `router`, deciding as `user` (the demo user the shell shows). */
export function registerApprovals(router: ConnectRouter, seed: DemoSeed, user: WhoAmIResponse): void {
  // The seed's approvals are shared with the other pages' demo handlers (a demo stop refuses
  // them in place, M22d), so they are read live and decided in place. Requests only this page
  // has (more history, the scripted arrival) live in `own`.
  const tables = approvalTables(seed);
  const { arrival, signIn } = tables;
  const view = (a: Approval) => displayOf(a, tables.extras);
  const shared = seed.approvals;
  const own = new Map(tables.history(Date.now()).map((a) => [a.id, a]));
  const all = () => [...shared.map(view), ...own.values()];
  const find = (id: string) => {
    const live = shared.find((a) => a.id === id);
    return live !== undefined ? view(live) : own.get(id);
  };
  const watchers = new Set<() => void>();
  const changed = () => {
    for (const w of watchers) w();
  };
  const challenges = new Map<string, Challenge>();
  const p = user.principal;
  const me = create(PrincipalRefSchema, p ? { id: p.id, kind: p.kind, display: p.display } : {});
  let script: "not started" | "started" = "not started";

  /** Records a decision on a pending approval; false when it is no longer pending. An approve
   *  below the approval's quorum is recorded and counted, and it stays pending (design/03 §3.15). */
  const decide = (id: string, by: PrincipalRef, via: string, decision: Decision, scope: GrantScope, comment: string): boolean => {
    const time = timestampFromMs(Date.now());
    const view = create(DecisionViewSchema, { principal: by, via, decision, scope, comment, time });
    const live = shared.find((a) => a.id === id);
    const target = live ?? own.get(id);
    if (target?.state !== ApprovalState.PENDING) return false;
    const counted = target.approvalsCounted + (decision === Decision.APPROVE ? 1 : 0);
    const ends = decision === Decision.DENY || counted >= Math.max(1, target.requiredApprovals);
    const fields = {
      approvalsCounted: counted,
      ...(ends
        ? { state: decision === Decision.APPROVE ? ApprovalState.APPROVED : ApprovalState.DENIED, decision, grantScope: scope, decidedVia: via, decidedBy: by, decidedTime: time }
        : {}),
    };
    if (live !== undefined) {
      Object.assign(live, fields);
      live.decisions.push(view);
    } else {
      own.set(id, create(ApprovalSchema, { ...target, ...fields, decisions: [...target.decisions, view] }));
    }
    changed();
    return true;
  };
  // The scripted arrival and Slack decision start with the first watcher, so they happen while
  // someone is looking at the queue.
  const startScript = () => {
    if (script === "started") return;
    script = "started";
    setTimeout(() => {
      const a = arrival.approval(Date.now());
      own.set(a.id, a);
      changed();
      setTimeout(() => {
        decide(a.id, create(PrincipalRefSchema, arrival.decider), "slack", Decision.APPROVE, GrantScope.ONCE, arrival.comment);
      }, arrival.decidedAfterMs - arrival.afterMs);
    }, arrival.afterMs);
  };
  const mayDecide = (projectId: string) =>
    user.effectivePermissions.some(
      (p) => p.permission === "approvals:decide" && (p.scope === "global" || p.scope === `project:${projectId}`),
    );
  const challenge = (id: string) => {
    const c = challenges.get(id);
    if (c === undefined) throw new ConnectError("challenge not found", Code.NotFound);
    return c;
  };

  router.service(ApprovalService, {
    listApprovals: (req) => {
      const states = req.states.length > 0 ? req.states : [ApprovalState.PENDING];
      return { approvals: all().filter((a) => states.includes(a.state)) };
    },
    getApproval: (req) => {
      const approval = find(req.approvalId);
      if (!approval) throw new ConnectError("approval not found", Code.NotFound);
      return { approval };
    },
    // A snapshot, then every approval whose state changed: on this page's own changes at once,
    // and on in-place changes by other demo handlers within a poll.
    async *watchApprovals(_req, ctx) {
      const sent = new Map<string, string>();
      const sig = (a: Approval) => `${String(a.state)}:${String(a.decisions.length)}`;
      let wake: () => void = () => undefined;
      const listener = () => {
        wake();
      };
      watchers.add(listener);
      try {
        for (const approval of all()) {
          sent.set(approval.id, sig(approval));
          yield { resumeToken: "demo.1", event: { case: "upsert", value: approval } };
        }
        yield { resumeToken: "demo.1", event: { case: "snapshotEnd", value: {} } };
        startScript();
        while (!ctx.signal.aborted) {
          await new Promise<void>((resolve) => {
            wake = resolve;
            const t = setTimeout(resolve, WATCH_POLL_MS);
            ctx.signal.addEventListener("abort", () => { clearTimeout(t); resolve(); }, { once: true });
          });
          for (const approval of all()) {
            if (sent.get(approval.id) === sig(approval)) continue;
            sent.set(approval.id, sig(approval));
            yield { resumeToken: "demo.2", event: { case: "upsert", value: approval } };
          }
        }
      } finally {
        watchers.delete(listener);
      }
    },
    beginDecision: (req) => {
      const approval = find(req.approvalId);
      if (!approval) throw new ConnectError("approval not found", Code.NotFound);
      if (approval.state !== ApprovalState.PENDING) throw new ConnectError("approval_not_pending", Code.FailedPrecondition);
      if (!mayDecide(approval.projectId)) throw new ConnectError("You don't have approvals:decide in this project.", Code.PermissionDenied);
      const scope = req.decision === Decision.APPROVE && req.grantScope === GrantScope.RUN && approval.widenAllowed ? GrantScope.RUN : GrantScope.ONCE;
      // fortd's refusals on a two-person approval: one decision per person, one scope (design/03 §3.15).
      if (approval.decisions.some((d) => d.principal?.id === me.id)) throw new ConnectError("already_decided", Code.FailedPrecondition);
      const first = approval.decisions.find((d) => d.decision === Decision.APPROVE);
      if (req.decision === Decision.APPROVE && first !== undefined && first.scope !== scope) throw new ConnectError("scope_mismatch", Code.FailedPrecondition);
      let settle: () => void = () => undefined;
      const settled = new Promise<void>((resolve) => { settle = resolve; });
      const c: Challenge = { id: `chl_demo_${String(challenges.size + 1)}`, approvalId: approval.id, decision: req.decision, scope, comment: req.comment, state: ChallengeState.WAITING, failure: "", settled, settle, timer: undefined };
      c.timer = setTimeout(() => {
        if (c.state !== ChallengeState.WAITING) return;
        if (decide(c.approvalId, me, "oidc", c.decision, c.scope, c.comment)) {
          c.state = ChallengeState.COMPLETED;
        } else {
          // Refused or decided meanwhile (a demo stop, a Slack decision): fail as fortd would.
          c.state = ChallengeState.FAILED;
          c.failure = find(c.approvalId)?.refusalReason === "agent_stopped" ? "agent_stopped" : "not_pending";
        }
        c.settle();
      }, DEMO_CONFIRM_MS);
      challenges.set(c.id, c);
      const expires = Math.min(Date.now() + 10 * 60_000, approval.expiresTime ? timestampMs(approval.expiresTime) : Infinity);
      const verb = req.decision === Decision.APPROVE ? "APPROVE" : "DENY";
      return {
        challengeId: c.id,
        verificationUri: signIn,
        verificationUriComplete: `${signIn}?user_code=${USER_CODE}`,
        userCode: USER_CODE,
        expiresTime: timestampFromMs(expires),
        pollInterval: durationFromMs(5_000),
        approval,
        bindingSummary: `${verb} ${scope === GrantScope.RUN ? "for this run" : "once"}: ${approval.agentName} → ${approval.toolServer}/${approval.tool}, hash ${approval.grantHashPrefix}`,
      };
    },
    async getChallenge(req, ctx) {
      const c = challenge(req.challengeId);
      if (c.state === ChallengeState.WAITING) {
        const ms = req.wait ? Number(req.wait.seconds) * 1000 + req.wait.nanos / 1e6 : 0;
        await wait(Math.min(ms, LONG_POLL_CAP_MS), ctx.signal, c.settled);
      }
      return {
        challengeId: c.id,
        state: c.state,
        failure: c.failure,
        ...(c.state === ChallengeState.COMPLETED ? { approval: find(c.approvalId) } : {}),
      };
    },
    cancelChallenge: (req) => {
      const c = challenge(req.challengeId);
      if (c.state === ChallengeState.WAITING) {
        clearTimeout(c.timer);
        c.state = ChallengeState.CANCELLED;
        c.settle();
      }
      return { state: c.state };
    },
  });
}

/** In the demo, "opening" the sign-in page opens nothing, so the recording stays on the console. */
export function demoWindowOpen(): void {
  window.open = () => window;
}
