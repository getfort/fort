import { lifetime } from "./support/session_fortd.js";
// The Ledger page (design/17 §3.7) against a fake transport: text-only rendering (CON-010), the
// query request, entry evidence with its checkpoint, stream pages, and online verification bound
// to the checkpoint it was checked against.
import { create } from "@bufbuild/protobuf";
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";

import { ClientsProvider } from "../src/api/clients.js";
import { fakeTransport } from "../src/api/fake.js";
import { demoSeed } from "../src/demo/seed.js";
import { AgentService } from "../src/gen/fort/v1/agent_service_pb.js";
import { type LedgerEntry, LedgerEntrySchema, LedgerService, Order, type QueryLedgerRequest } from "../src/gen/fort/v1/ledger_service_pb.js";
import Page from "../src/pages/ledger/index.js";

const seed = demoSeed(new Date("2026-11-03T12:06:00Z"));
const EVIL = "<img src=x onerror=alert(1)>";

type Ledger = Partial<ServiceImpl<typeof LedgerService>>;

function entry(stream: string, seq: number, kind: string, core: Record<string, unknown>): LedgerEntry {
  return create(LedgerEntrySchema, { streamId: stream, seq: BigInt(seq), ts: "2026-11-03T12:04:11.000Z", kind, entryJson: JSON.stringify({ kind, ...core }), hash: "ab".repeat(32) });
}

const DECIDED = entry("agent:a1", 42, "approval_decided", {
  actor: { kind: "principal", principal_id: "usr_lina", via: "slack", display: "Lina Park" },
  decision: { layer: "fort_approvals", verdict: "allow", rule_ids: ["ops/agents/sre#restart"], bundle_hash: "3f".repeat(32), engine_id: "cedar@4.14.0" },
  payload: { approval_id: "apr_1", decision: "approve", scope: "once", step_up: { method: "slack" } },
});

const checkpoint = (seq: number) => ({ checkpoint: { checkpointJson: JSON.stringify({ seq, key_id: "ed25519:5f3c9a1e", ts: "2026-11-03T12:05:00.000Z" }), keyId: "ed25519:5f3c9a1e", signature: "00" } });

function base(over: Ledger = {}): Ledger {
  return {
    listStreams: () => ({ streams: [{ streamId: "agent:a1", firstSeq: 1n, lastSeq: 42n, headHash: "cd".repeat(32), lastTs: "2026-11-03T12:04:11.000Z", lastCheckpointSeq: 41n }] }),
    queryLedger: () => ({ entries: [DECIDED] }),
    getCheckpoint: () => checkpoint(100),
    verifyRange: (req) => ({ report: { valid: true, entriesChecked: req.toSeq, checkpointsChecked: 1n } }),
    ...over,
  };
}

function renderPage(ledger: Ledger, path = "/ledger") {
  const transport = fakeTransport((router) => {
    router.service(LedgerService, ledger);
    router.service(AgentService, { listAgents: () => ({ agents: [{ id: "a1", projectName: "platform-ops", name: "sre-agent" }] }) });
  });
  return render(
    <MemoryRouter initialEntries={[path]}>
      <ClientsProvider transport={transport} session={seed.session} lifetime={lifetime(seed.session)}>
        <Page />
      </ClientsProvider>
    </MemoryRouter>,
  );
}

describe("ledger page", () => {
  it("con_010_ledger_text_only", async () => {
    // contract: CON-010 (C-18: ledger strings are text, never markup)
    const evil = entry("agent:a1", 43, "approval_decided", {
      actor: { kind: "principal", principal_id: "usr_x", via: "slack", display: EVIL },
      payload: { decision: "deny", comment: EVIL, step_up: { method: "slack" } },
    });
    const unknown = entry("agent:a1", 44, "future_kind", { actor: {}, payload: { [EVIL]: EVIL } });
    const { container } = renderPage(base({ queryLedger: () => ({ entries: [evil, unknown] }) }));
    expect(await screen.findByText(`deny · via slack · “${EVIL}”`)).toBeDefined();
    expect(screen.getByText(EVIL)).toBeDefined();
    fireEvent.click(screen.getByText(`deny · via slack · “${EVIL}”`));
    expect(await screen.findByText(`${EVIL} via slack`)).toBeDefined();
    expect(container.querySelector("img")).toBeNull();
  });

  it("ledger_query_request", async () => {
    const seen: QueryLedgerRequest[] = [];
    renderPage(
      base({
        queryLedger: (req) => {
          seen.push(req);
          return seen.length === 1 ? { entries: [DECIDED], nextPageToken: "p2" } : { entries: [entry("agent:a1", 41, "grant_created", { actor: {}, payload: { grant_id: "g1", scope: "once", max_uses: 1 } })] };
        },
      }),
      "/ledger?stream=agent:a1&approval=apr_1",
    );
    await screen.findByText("approve · once · via slack");
    expect(seen[0]).toMatchObject({ streamIds: ["agent:a1"], approvalId: "apr_1", includeBody: false, order: Order.DESC, pageSize: 100, pageToken: "" });
    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    expect(await screen.findByText("grant g1 · once · 1 use")).toBeDefined();
    expect(seen[1]?.pageToken).toBe("p2");
    expect(screen.getByText("approve · once · via slack")).toBeDefined();
  });

  it("ledger_filters_reset_results_and_paging", async () => {
    // A new query shows none of the old one's rows or cursor while it loads, and a query run
    // again starts from its first page.
    const seen: QueryLedgerRequest[] = [];
    let release: (() => void) | undefined;
    renderPage(
      base({
        queryLedger: async (req) => {
          seen.push(req);
          if (req.kinds[0] === "grant_created") {
            await new Promise<void>((r) => (release = r));
            return { entries: [entry("agent:a1", 41, "grant_created", { actor: {}, payload: { grant_id: "g9", scope: "once", max_uses: 1 } })], nextPageToken: "n2" };
          }
          return req.pageToken === "p2" ? { entries: [entry("agent:a1", 40, "step_up_started", { actor: {}, payload: { requested: "approve", widen_scope: "once", method: "slack" } })] } : { entries: [DECIDED], nextPageToken: "p2" };
        },
      }),
    );
    await screen.findByText("approve · once · via slack");
    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    await screen.findByText("approve · once · slack");
    fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "grant_created" } });
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() => {
      expect(screen.queryByText("approve · once · via slack")).toBeNull();
    });
    expect(screen.queryByRole("button", { name: "Load more" })).toBeNull();
    await act(async () => {
      release?.();
      await Promise.resolve();
    });
    expect(await screen.findByText("grant g9 · once · 1 use")).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    await waitFor(() => {
      expect(seen.at(-1)).toMatchObject({ kinds: ["grant_created"], pageToken: "n2" });
    });
    // Back to the first query: its first page only, not the page loaded before.
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(await screen.findByText("approve · once · via slack")).toBeDefined();
    expect(screen.queryByText("approve · once · slack")).toBeNull();
  });

  it("ledger_checkpoint_belongs_to_the_selected_stream", async () => {
    // Stream b's checkpoint is still loading: the detail must not show stream a's.
    const other = entry("agent:b2", 7, "approval_decided", { actor: { kind: "principal", principal_id: "usr_x", via: "oidc" }, payload: { decision: "deny", step_up: { method: "oidc_device" } } });
    let releaseB: (() => void) | undefined;
    renderPage(
      base({
        queryLedger: () => ({ entries: [DECIDED, other] }),
        getCheckpoint: async (req) => {
          if (req.streamId === "agent:b2") await new Promise<void>((r) => (releaseB = r));
          return checkpoint(req.streamId === "agent:b2" ? 5 : 100);
        },
      }),
    );
    fireEvent.click(await screen.findByText("approve · once · via slack"));
    expect(await screen.findByText(/Covered by signed checkpoint #100/)).toBeDefined();
    fireEvent.click(screen.getByText("deny · via oidc"));
    expect(await screen.findByText("Checking signed checkpoints…")).toBeDefined();
    expect(screen.queryByText(/Covered by signed checkpoint #100/)).toBeNull();
    await act(async () => {
      releaseB?.();
      await Promise.resolve();
    });
    expect(await screen.findByText(/Not yet covered by a signed checkpoint/)).toBeDefined();
  });

  it("ledger_search_again_refreshes", async () => {
    let calls = 0;
    renderPage(
      base({
        queryLedger: () => {
          calls += 1;
          if (calls === 1) throw new ConnectError("down", Code.Unavailable);
          return { entries: [DECIDED] };
        },
      }),
    );
    expect(await screen.findByText(/Fort is unavailable/)).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    expect(await screen.findByText("approve · once · via slack")).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() => {
      expect(calls).toBe(3);
    });
  });

  it.each([
    ["unavailable", () => { throw new ConnectError("down", Code.Unavailable); }, /Couldn't read this stream's checkpoint/],
    ["absent", () => { throw new ConnectError("none", Code.NotFound); }, /Not yet covered by a signed checkpoint/],
    ["unreadable", () => ({ checkpoint: { checkpointJson: "{bad", keyId: "k", signature: "" } }), /could not be read, so coverage is unknown/],
  ])("ledger_checkpoint_states %s", async (_name, getCheckpoint, text) => {
    renderPage(base({ getCheckpoint }));
    fireEvent.click(await screen.findByText("approve · once · via slack"));
    expect(await screen.findByText(text)).toBeDefined();
  });

  it("ledger_load_more_recovers", async () => {
    let more = 0;
    renderPage(
      base({
        queryLedger: (req) => {
          if (req.pageToken === "") return { entries: [DECIDED], nextPageToken: "p2" };
          more += 1;
          if (more === 1) throw new ConnectError("down", Code.Unavailable);
          return { entries: [entry("agent:a1", 41, "grant_created", { actor: {}, payload: { grant_id: "g1", scope: "once", max_uses: 1 } })] };
        },
      }),
    );
    await screen.findByText("approve · once · via slack");
    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    expect(await screen.findByText(/Fort is unavailable/)).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    expect(await screen.findByText("grant g1 · once · 1 use")).toBeDefined();
    expect(screen.queryByText(/Fort is unavailable/)).toBeNull();
  });

  it("ledger_entry_detail_and_checkpoint", async () => {
    renderPage(base({ getCheckpoint: () => checkpoint(100) }));
    fireEvent.click(await screen.findByText("approve · once · via slack"));
    const detail = (await screen.findByText("Lina Park via slack")).closest("section");
    if (!detail) throw new Error("no detail");
    expect(within(detail).getByText("fort_approvals")).toBeDefined();
    expect(within(detail).getByText("ops/agents/sre#restart")).toBeDefined();
    expect((await within(detail).findByText(/Covered by signed checkpoint #100/)).textContent).toContain("ed25519:5f3c9a1e");
  });

  it("ledger_entry_not_yet_covered", async () => {
    renderPage(base({ getCheckpoint: () => checkpoint(40) }));
    fireEvent.click(await screen.findByText("approve · once · via slack"));
    expect(await screen.findByText(/Not yet covered by a signed checkpoint/)).toBeDefined();
  });

  it("ledger_streams_all_pages", async () => {
    const page = (ids: string[], next: string) => ({ streams: ids.map((streamId) => ({ streamId, lastSeq: 10n, lastCheckpointSeq: 10n })), nextPageToken: next });
    const verified: string[] = [];
    renderPage(
      base({
        listStreams: (req) => (req.pageToken === "" ? page(["system"], "2") : req.pageToken === "2" ? page(["agent:a1"], "3") : page(["tools:prj_x"], "")),
        verifyRange: (req) => {
          verified.push(req.streamId);
          return { report: { valid: true, entriesChecked: 10n } };
        },
      }),
    );
    // In the stream table and the stream selector.
    expect((await screen.findAllByText("tools:prj_x")).length).toBe(2);
    fireEvent.click(screen.getByRole("button", { name: "Verify all readable streams" }));
    await waitFor(() => {
      expect(verified).toEqual(["system", "agent:a1", "tools:prj_x"]);
    });
  });

  it("ledger_verify_names_the_checked_checkpoint", async () => {
    // The checkpoint advances from #100 to #200 between the two calls: the report must name #100.
    let cp = 100;
    const ranges: bigint[] = [];
    renderPage(
      base({
        getCheckpoint: () => {
          const res = checkpoint(cp);
          cp = 200;
          return res;
        },
        verifyRange: (req) => {
          ranges.push(req.toSeq);
          return { report: { valid: true, entriesChecked: req.toSeq } };
        },
      }),
    );
    fireEvent.click(await screen.findByRole("button", { name: "Verify platform-ops/sre-agent" }));
    expect(await screen.findByText(/to checkpoint #100/)).toBeDefined();
    expect(ranges).toEqual([100n]);
    expect(screen.queryByText(/#200/)).toBeNull();
  });

  it("ledger_verify_without_checkpoint_and_findings", async () => {
    const ranges: bigint[] = [];
    renderPage(
      base({
        getCheckpoint: () => {
          throw new ConnectError("none", Code.NotFound);
        },
        verifyRange: (req) => {
          ranges.push(req.toSeq);
          return { report: { valid: false, entriesChecked: 42n, findings: [{ code: "LED-V003", severity: "error", streamId: "agent:a1", seq: 17n, detail: "hash mismatch" }] } };
        },
      }),
    );
    fireEvent.click(await screen.findByRole("button", { name: "Verify platform-ops/sre-agent" }));
    expect(await screen.findByText(/no signed checkpoint yet/)).toBeDefined();
    expect(ranges).toEqual([0n]);
    expect(screen.getByText("findings")).toBeDefined();
    expect(screen.getByRole("list", { name: "Verification findings" }).textContent).toContain("hash mismatch");
  });

  it("ledger_names_fall_back_to_ids", async () => {
    const transport = fakeTransport((router) => {
      router.service(LedgerService, base());
      router.service(AgentService, {
        listAgents: () => {
          throw new ConnectError("no", Code.PermissionDenied);
        },
      });
    });
    render(
      <MemoryRouter initialEntries={["/ledger"]}>
        <ClientsProvider transport={transport} session={seed.session} lifetime={lifetime(seed.session)}>
          <Page />
        </ClientsProvider>
      </MemoryRouter>,
    );
    expect((await screen.findAllByText("agent:a1")).length).toBeGreaterThan(0);
  });
});
