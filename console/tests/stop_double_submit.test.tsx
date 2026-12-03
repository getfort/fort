// contract: API-007
// C-21 (design/17 §7): a double click on "Stop all agents now" sends one StopAll; a retry after a
// network error reuses the dialog's request_id; reopening the dialog mints a new one.
import { Code, ConnectError } from "@connectrpc/connect";
import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import type { StopAllRequest } from "../src/gen/fort/v1/agent_service_pb.js";
import { agent, fakeFort, renderAt, typeInto } from "./support/stop_fixtures.js";

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

async function openAndFill() {
  fireEvent.click(screen.getByRole("button", { name: "Stop…" }));
  await screen.findByRole("dialog", { name: "Stop all agents" });
  typeInto(/^Reason/, "checkout is looping");
  typeInto(/^Type "stop all"/, "stop all");
  return screen.findByRole("button", { name: "Stop all agents now" });
}

describe("api_007_console_stop_double_submit", () => {
  it("sends one StopAll for a double click, the same id on retry, a new id per opening", async () => {
    const sent: StopAllRequest[] = [];
    let release: () => void = () => undefined;
    let failNext = false;
    const transport = fakeFort({
      agents: [agent("sre-agent")],
      permissions: [["agents:stop", "global"]],
      agentService: {
        stopAll: async (req) => {
          sent.push(req);
          if (failNext) {
            failNext = false;
            throw new ConnectError("network", Code.Unavailable);
          }
          await new Promise<void>((resolve) => { release = resolve; });
          return { stopId: "stp_1", affectedAgents: 1, persisted: true };
        },
      },
    });
    renderAt("/agents", transport);

    // A double click while the first call is in flight.
    let submit = await openAndFill();
    await waitFor(() => { expect(submit).toHaveProperty("disabled", false); });
    act(() => {
      fireEvent.click(submit);
      fireEvent.click(submit);
    });
    await waitFor(() => { expect(sent).toHaveLength(1); });
    act(() => { release(); });
    expect(await screen.findByText(/All agents are stopped/)).toBeDefined();
    expect(sent).toHaveLength(1);
    const first = sent[0]?.requestId ?? "";
    expect(first).toMatch(UUID_V4);

    // Reopen: a new id. The first try fails; the retry reuses that id.
    fireEvent.click(screen.getByText("Close", { selector: "button" }));
    failNext = true;
    submit = await openAndFill();
    fireEvent.click(submit);
    expect(await screen.findByText("Fort is unavailable. Try again.")).toBeDefined();
    // The first try may have gone through: the reason no longer takes edits, the retry resends it.
    typeInto(/^Reason/, "a different reason");
    expect(screen.getByRole("textbox", { name: /^Reason/ })).toHaveProperty("value", "checkout is looping");
    fireEvent.click(screen.getByRole("button", { name: "Stop all agents now" }));
    await waitFor(() => { expect(sent).toHaveLength(3); });
    act(() => { release(); });
    await screen.findByText(/All agents are stopped/);
    expect(sent[1]?.requestId).toMatch(UUID_V4);
    expect(sent[1]?.requestId).not.toBe(first);
    expect(sent[2]?.requestId).toBe(sent[1]?.requestId);
    expect(sent.map((r) => r.reason)).toEqual(["checkout is looping", "checkout is looping", "checkout is looping"]);
  });
});
