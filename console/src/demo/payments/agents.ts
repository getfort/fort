// The payments story's agent data (FU #186): an agent card and recent ledger activity per
// Sorami Pay agent, the operator stop on payments-ops/disputes, and the story's admin.
import type { AgentTables, CardSpec, Event } from "../seed-agents.js";

const CARDS: Record<string, CardSpec> = {
  "payout-agent": {
    description: "Matches merchant settlements and prepares payout batches and bank transfers.",
    servers: {
      payouts: [
        ["list_payout_batches", "allow"],
        ["get_beneficiary", "allow"],
        ["create_bank_transfer", "ask", { summary: "Move ¥10,000,000 or more, or pay a new beneficiary", when: ["amount", "is ¥10,000,000 or more, or the beneficiary is new"], expiryMin: 30 }],
        ["create_bank_transfer", "ask", { summary: "Pay a known beneficiary", when: ["amount", "is under ¥10,000,000"], expiryMin: 30 }],
        ["release_payout_batch", "ask", { summary: "Release a payout batch", expiryMin: 30 }],
        ["change_beneficiary_bank_details", "deny", { reason: "bank_details" }],
      ],
      "ledger-db": [
        ["query", "allow", { when: ["sql", "is a read-only statement"] }],
      ],
    },
  },
  "fx-report": {
    description: "Writes the daily FX settlement report.",
    servers: { "ledger-db": [["query", "allow"]] },
    egress: [{ name: "fx-rates", host: "api.fxrates.sorami-pay.example", ports: [443], access: "read-only" }],
  },
  refunds: {
    description: "Issues merchant and customer refunds within policy limits.",
    servers: {
      payments: [
        ["get_payment", "allow"],
        ["issue_refund", "allow", { when: ["amount", "is ¥100,000 or less"] }],
        ["issue_refund", "ask", { summary: "Refund more than ¥100,000", when: ["amount", "is over ¥100,000"], expiryMin: 15 }],
        ["void_authorization", "ask", { summary: "Void a card authorization", expiryMin: 15 }],
      ],
    },
  },
  disputes: {
    description: "Answers card disputes and chargebacks with evidence.",
    servers: { payments: [["get_payment", "allow"], ["issue_refund", "deny", { reason: "not_this_agent" }]] },
  },
  "fraud-triage": {
    description: "Triages fraud alerts. Read-only.",
    servers: { merchants: [["get_merchant", "allow"], ["freeze_merchant", "deny", { reason: "read_only_agent" }]] },
  },
  "merchant-kyc": {
    description: "Checks merchant KYC documents and flags mismatches.",
    servers: {
      merchants: [
        ["get_merchant", "allow"],
        ["get_kyc_documents", "allow"],
        ["freeze_merchant", "ask", { summary: "Freeze a merchant and hold its payouts", expiryMin: 10 }],
      ],
    },
  },
  "ticket-triage": {
    description: "Tags merchant support tickets and drafts first replies.",
    servers: {
      tickets: [
        ["list_tickets", "allow"],
        ["add_tag", "allow"],
        ["reply_to_merchant", "ask", { summary: "Reply to a merchant", expiryMin: 20 }],
        ["delete_ticket", "deny", { reason: "destructive" }],
      ],
    },
  },
};

const EVENTS: Record<string, Event[]> = {
  "payout-agent": [
    [190, "ask", "payouts", "create_bank_transfer", "apr_01JCK7Q3"],
    [199, "allow", "payouts", "get_beneficiary"],
    [1_745, "allow", "payouts", "release_payout_batch"],
    [1_900, "ask", "payouts", "release_payout_batch", "apr_01JCK1K1"],
    [2_100, "allow", "ledger-db", "query"],
    [2_990, "deny", "payouts", "change_beneficiary_bank_details", "arc_deny_bank_details"],
    [3_400, "allow", "payouts", "list_payout_batches"],
    [3_900, "allow", "net", "api.anthropic.com"],
  ],
  "fx-report": [
    [300, "allow", "ledger-db", "query"],
    [900, "allow", "net", "api.fxrates.sorami-pay.example"],
    [1_800, "deny", "net", "pastebin.example.org"],
  ],
  refunds: [
    [140, "ask", "payments", "issue_refund", "apr_01JCK8R2"],
    [150, "allow", "payments", "get_payment"],
    [820, "allow", "payments", "issue_refund"],
    [1_600, "allow", "payments", "issue_refund"],
    [3_500, "ask", "payments", "issue_refund", "apr_01JCK0J9"],
    [3_900, "allow", "net", "api.openai.com"],
  ],
  disputes: [
    [2_520, "allow", "payments", "get_payment"],
    [2_700, "deny", "payments", "issue_refund", "arc_deny_not_this_agent"],
    [3_100, "allow", "payments", "get_payment"],
  ],
  "fraud-triage": [
    [60, "allow", "merchants", "get_merchant"],
    [700, "deny", "merchants", "freeze_merchant", "arc_deny_read_only_agent"],
    [1_300, "allow", "merchants", "get_merchant"],
  ],
  "merchant-kyc": [
    [125, "ask", "merchants", "freeze_merchant", "apr_01JCK9S5"],
    [130, "allow", "merchants", "get_kyc_documents"],
    [600, "allow", "merchants", "get_merchant"],
  ],
  "ticket-triage": [
    [60, "allow", "tickets", "list_tickets"],
    [400, "allow", "tickets", "add_tag"],
    [1_100, "deny", "tickets", "delete_ticket", "arc_deny_destructive"],
  ],
};

/** Sorami Pay's agent data. */
export const PAYMENTS_TABLES: AgentTables = {
  cards: CARDS,
  events: EVENTS,
  stops: { disputes: { principal: "usr_ren", reason: "replying twice to the same dispute", agoMin: 41 } },
  admin: { id: "usr_yuki", display: "Yuki Nakamura", subject: "yuki@sorami-pay.example", issuer: "sorami" },
};
