// The stop dialog's rules (design/17 §3.5): a reason is required, stop all waits for `stop all`
// typed exactly, the effect counts follow every page, and the top bar's Stop… offers "Stop only"
// on an agent page only.
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { type Approval, ApprovalSchema, ApprovalState, type ListApprovalsRequest } from "../src/gen/fort/v1/approval_service_pb.js";
import { agent, fakeFort, renderAt, typeInto } from "./support/stop_fixtures.js";

const sre = agent("sre-agent", { projectId: "prj_platform", projectName: "platform-ops" });
const other = agent("k8s-janitor", { projectId: "prj_platform", projectName: "platform-ops" });
const NOW = Date.now();

function approval(i: number, agentId: string, expiresIn: number): Approval {
  return create(ApprovalSchema, { id: `apr_${String(i).padStart(4, "0")}`, agentId, agentName: "x", state: ApprovalState.PENDING, expiresTime: timestampFromMs(NOW + expiresIn) });
}

/** Three pages: 100, 100, then 1. sre-agent's only approval, with the earliest expiry, is on page 3. */
const PAGES = [
  Array.from({ length: 100 }, (_, i) => approval(i, other.id, 3_600_000)),
  Array.from({ length: 100 }, (_, i) => approval(100 + i, other.id, 3_600_000)),
  [approval(200, sre.id, 95_000)],
];

function pagedApprovals(requests: ListApprovalsRequest[]) {
  return {
    listApprovals: (req: ListApprovalsRequest) => {
      requests.push(req);
      const page = req.pageToken === "" ? 0 : Number(req.pageToken);
      const rows = (PAGES[page] ?? []).filter((a) => req.agentId === "" || a.agentId === req.agentId);
      return { approvals: rows, nextPageToken: page < PAGES.length - 1 ? String(page + 1) : "" };
    },
  };
}

const PERMS = [["agents:stop", "global"]] as const;

describe("stop_dialog_rules", () => {
  it("needs a reason, and `stop all` typed exactly", async () => {
    renderAt("/agents", fakeFort({ agents: [sre], permissions: PERMS }));
    fireEvent.click(screen.getByRole("button", { name: "Stop…" }));
    const submit = await screen.findByRole("button", { name: "Stop all agents now" });
    expect(submit).toHaveProperty("disabled", true);
    typeInto(/^Type "stop all"/, "stop all");
    expect(submit).toHaveProperty("disabled", true); // no reason yet
    typeInto(/^Reason/, "   ");
    expect(submit).toHaveProperty("disabled", true); // blank is no reason
    typeInto(/^Reason/, "pausing for the incident");
    for (const wrong of ["stop al", "Stop all", "stop all ", "STOP ALL"]) {
      typeInto(/^Type "stop all"/, wrong);
      expect(submit).toHaveProperty("disabled", true);
    }
    typeInto(/^Type "stop all"/, "stop all");
    expect(submit).toHaveProperty("disabled", false);
  });

  it("counts every page of pending approvals, with the server's agent filter for one agent", async () => {
    const requests: ListApprovalsRequest[] = [];
    renderAt("/agents/platform-ops/sre-agent", fakeFort({ agents: [sre, other], permissions: PERMS, approvalService: pagedApprovals(requests) }));
    fireEvent.click(await screen.findByRole("button", { name: "Stop agent" }));
    const dialog = await screen.findByRole("dialog", { name: "Stop platform-ops/sre-agent" });
    expect(await within(dialog).findByText("1 pending approval will be refused")).toBeDefined();
    const filtered = requests.filter((r) => r.agentId !== "");
    expect(filtered.map((r) => r.pageToken)).toEqual(["", "1", "2"]);
    expect(filtered.every((r) => r.agentId === sre.id && r.states.includes(ApprovalState.PENDING))).toBe(true);
  });

  it("counts all pages for stop all, and the Overview's next expiry comes from the last page", async () => {
    renderAt("/", fakeFort({ agents: [sre, other], permissions: PERMS, approvalService: pagedApprovals([]) }));
    expect(await screen.findByText(/^Next expires in 1:3\d$/)).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Stop…" }));
    const dialog = await screen.findByRole("dialog", { name: "Stop all agents" });
    expect(await within(dialog).findByText("201 pending approvals will be refused")).toBeDefined();
  });

  it("offers Stop only <agent> from the top bar on an agent page, and not elsewhere", async () => {
    const view = renderAt("/agents/platform-ops/sre-agent", fakeFort({ agents: [sre], permissions: PERMS }));
    await screen.findByRole("heading", { level: 1, name: "sre-agent" });
    fireEvent.click(screen.getByRole("button", { name: "Stop…" }));
    expect(await screen.findByRole("button", { name: "Stop only platform-ops/sre-agent" })).toBeDefined();
    view.unmount();

    renderAt("/", fakeFort({ agents: [sre], permissions: PERMS }));
    fireEvent.click(screen.getByRole("button", { name: "Stop…" }));
    await screen.findByRole("dialog", { name: "Stop all agents" });
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByRole("button", { name: /^Stop only/ })).toBeNull();
  });

  it("brings the stop controls back over the release dialog when Stop… is clicked", { timeout: 30_000 }, async () => {
    const sent: string[] = [];
    renderAt(
      "/agents",
      fakeFort({ agents: [sre], permissions: [...PERMS, ["system:admin", "global"]], agentService: { stopAll: (req) => { sent.push(req.reason); return { affectedAgents: 1 }; } } }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Stop…" }));
    const stop = await screen.findByRole("dialog", { name: "Stop all agents" });
    fireEvent.click(await within(stop).findByRole("button", { name: "Release global stop…" }));
    expect(await screen.findByRole("dialog", { name: "Release the global stop" })).toBeDefined();

    fireEvent.click(screen.getByRole("button", { name: "Stop…" }));
    expect(screen.queryByRole("dialog", { name: "Release the global stop" })).toBeNull();
    const dialogs = document.querySelectorAll(".fort-dialog");
    expect(dialogs[dialogs.length - 1]).toBe(screen.getByRole("dialog", { name: "Stop all agents" }));
    typeInto(/^Reason/, "runaway agent");
    typeInto(/^Type "stop all"/, "stop all");
    fireEvent.click(screen.getByRole("button", { name: "Stop all agents now" }));
    expect(await screen.findByText(/All agents are stopped/)).toBeDefined();
    expect(sent).toEqual(["runaway agent"]);
  });
});
