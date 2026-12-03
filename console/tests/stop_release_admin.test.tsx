// contract: STP-004
// Release needs `system:admin` (STP-004): without it no release control renders anywhere; with it,
// it does; a forced release the server refuses shows the server's own message.
import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { AgentState, type ReleaseAgentRequest, StopScope } from "../src/gen/fort/v1/agent_service_pb.js";
import { ErrorCode, ErrorDetailSchema } from "../src/gen/fort/v1/common_pb.js";
import { agent, fakeFort, renderAt, typeInto } from "./support/stop_fixtures.js";

const stopped = agent("refund-bot", { state: AgentState.STOPPED, stopScope: StopScope.AGENT });
const OPERATOR = [["agents:stop", "global"], ["agents:stop", "project:prj_ops"]] as const;
const ADMIN = [...OPERATOR, ["system:admin", "global"]] as const;

async function releaseControls(path: string, permissions: readonly (readonly [string, string])[]) {
  const view = renderAt(path, fakeFort({ agents: [stopped], permissions }));
  await screen.findByRole("heading", { level: 1 });
  await screen.findAllByText("refund-bot", { exact: false });
  // Let WhoAmI answer before looking.
  await new Promise((r) => setTimeout(r, 50));
  fireEvent.click(screen.getByRole("button", { name: "Stop…" }));
  await screen.findByRole("dialog", { name: "Stop all agents" });
  await new Promise((r) => setTimeout(r, 50));
  const found = screen.queryAllByRole("button", { name: /^Release/ }).map((b) => b.textContent);
  view.unmount();
  return found;
}

describe("stp_004_console_release_hidden_without_admin", () => {
  it("renders no release control without system:admin", async () => {
    expect(await releaseControls("/", OPERATOR)).toEqual([]);
    expect(await releaseControls("/agents/ops/refund-bot", OPERATOR)).toEqual([]);
  });

  it("renders the release controls for system:admin", async () => {
    expect(await releaseControls("/", ADMIN)).toEqual(["Release global stop…", "Release global stop…"]);
    expect(await releaseControls("/agents/ops/refund-bot", ADMIN)).toEqual(["Release agent…", "Release global stop…"]);
    // A global stop on the agent points to the global release: ReleaseAgent can't lift it.
    stopped.stopScope = StopScope.ALL;
    expect(await releaseControls("/agents/ops/refund-bot", ADMIN)).toEqual(["Release global stop…", "Release global stop…"]);
    stopped.stopScope = StopScope.AGENT;
  });

  it("shows the server's PERMISSION_DENIED when a release is forced", async () => {
    const sent: ReleaseAgentRequest[] = [];
    const detail = create(ErrorDetailSchema, { code: ErrorCode.PERMISSION_DENIED, message: "Releasing a stop needs system:admin at global scope." });
    renderAt(
      "/agents/ops/refund-bot",
      fakeFort({
        agents: [stopped],
        permissions: ADMIN,
        agentService: {
          releaseAgent: (req) => {
            sent.push(req);
            throw new ConnectError("denied", Code.PermissionDenied, undefined, [{ desc: ErrorDetailSchema, value: detail }]);
          },
        },
      }),
    );
    fireEvent.click(await screen.findByRole("button", { name: "Release agent…" }));
    await screen.findByRole("dialog", { name: "Release ops/refund-bot" });
    typeInto(/^Reason/, "fixed the refund loop");
    fireEvent.click(screen.getByRole("button", { name: "Release now" }));
    expect(await screen.findByText("Releasing a stop needs system:admin at global scope.")).toBeDefined();
    // A retry resends the same request and reason (API-007), whatever is typed after the first.
    typeInto(/^Reason/, "edited");
    fireEvent.click(screen.getByRole("button", { name: "Release now" }));
    await waitFor(() => { expect(sent).toHaveLength(2); });
    expect(sent[1]?.requestId).toBe(sent[0]?.requestId);
    expect(sent.map((r) => r.reason)).toEqual(["fixed the refund loop", "fixed the refund loop"]);
  });
});
