// The payments story's approval data beyond its seed (FU #186): the decided rows' missing fields,
// more history, the scripted payout batch that arrives while the page is open, and Sorami Pay's
// sign-in page. Every name and number is made up.
import { timestampFromMs } from "@bufbuild/protobuf/wkt";

import { type Approval, ApprovalState, Decision, GrantScope } from "../../gen/fort/v1/approval_service_pb.js";
import { type ApprovalTables, type Arrival, type Extra, person, row } from "../seed-approvals.js";

const MIN = 60_000;
const HOUR = 60 * MIN;

/** Fields the payments seed's decided rows don't carry. */
const DECIDED_EXTRAS: Readonly<Record<string, Extra>> = {
  apr_01JCK1K1: { server: "payouts", tool: "release_payout_batch", agentId: "agt_treasury_payout-agent", generation: 6, prefix: "e41d07b2a9c3f518", rule: "treasury/agents/payout-agent.yaml#large-transfer", args: '{ "batch_id": "pob_01JCK0Z7", "merchants": 214, "amount": 38200000, "currency": "JPY" }' },
  apr_01JCK0J9: { server: "payments", tool: "issue_refund", agentId: "agt_payments-ops_refunds", generation: 11, prefix: "9b3f6a20d8e1c47a", rule: "payments-ops/agents/refunds.yaml#over-limit", args: '{ "payment_id": "pay_01JCJ7K2QD", "amount": 260000, "currency": "JPY", "reason": "customer_request" }' },
};

/** Three more decided requests, only on the Approvals page: approved once, expired, refused after
 *  the disputes stop. */
function moreHistory(now: number): Approval[] {
  const runAt = now - 2 * HOUR;
  return [
    row(
      { id: "apr_01JCJZH4", project: "treasury", agent: "payout-agent", generation: 6, server: "payouts", tool: "create_bank_transfer", args: '{ "beneficiary_id": "ben_01HY4M2RQ7", "beneficiary_name": "Hoshino Logistics K.K.", "amount": 3400000, "currency": "JPY", "reference": "INV-2026-10-4390" }', rule: "treasury/agents/payout-agent.yaml#under-10m", prefix: "c2a81f09e7d3b650" },
      now,
      {
        state: ApprovalState.APPROVED,
        decision: Decision.APPROVE,
        grantScope: GrantScope.ONCE,
        decidedVia: "oidc",
        decidedBy: person("Haruto Sato"),
        decidedTime: timestampFromMs(runAt),
        decisions: [{ principal: person("Haruto Sato"), via: "oidc", decision: Decision.APPROVE, scope: GrantScope.ONCE, comment: "known supplier, matches PO-88120", time: timestampFromMs(runAt) }],
      },
    ),
    row(
      { id: "apr_01JCJY2C", project: "payments-ops", agent: "refunds", generation: 11, server: "payments", tool: "void_authorization", args: '{ "authorization_id": "auth_01JCJ2P8VX", "amount": 154000, "currency": "JPY" }', rule: "payments-ops/agents/refunds.yaml#void-ask", prefix: "71f0d3c8a2be9465" },
      now,
      { state: ApprovalState.EXPIRED },
    ),
    row(
      { id: "apr_01JCJX7N", project: "payments-ops", agent: "disputes", generation: 4, server: "payments", tool: "issue_refund", args: '{ "payment_id": "pay_01JCH6T3NB", "amount": 98000, "currency": "JPY", "reason": "chargeback" }', rule: "payments-ops/agents/disputes.yaml#refund-ask", prefix: "0e6b94d2f1a7c385" },
      now,
      { state: ApprovalState.REFUSED, refusalReason: "agent_stopped", expiresTime: timestampFromMs(now - 41 * MIN) },
    ),
  ];
}

/** A payout batch that arrives while the demo runs, which Haruto Sato approves. */
const ARRIVAL: Arrival = {
  afterMs: 40_000,
  decidedAfterMs: 100_000,
  decider: person("Haruto Sato"),
  comment: "weekly merchant payout, matches the settlement file",
  approval: (now: number): Approval =>
    row(
      { id: "apr_01JCKAT6", project: "treasury", agent: "payout-agent", generation: 6, server: "payouts", tool: "release_payout_batch", args: '{ "batch_id": "pob_01JCKAT2", "merchants": 96, "amount": 8650000, "currency": "JPY" }', rule: "treasury/agents/payout-agent.yaml#under-10m", prefix: "3d7c1e95b0a4f826" },
      now,
      { state: ApprovalState.PENDING, requestedTime: timestampFromMs(now), expiresTime: timestampFromMs(now + 15 * MIN) },
    ),
};

/** Sorami Pay's approval data. */
export const PAYMENTS_APPROVALS: ApprovalTables = {
  extras: DECIDED_EXTRAS,
  history: moreHistory,
  arrival: ARRIVAL,
  signIn: "https://sso.sorami-pay.example/activate",
};
