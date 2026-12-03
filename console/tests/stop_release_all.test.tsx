// Release-all is always offered to admins, even with no agents to show, and `released` is read as
// a count of stops released, never as a flag (impl-plan §1, ReleaseDialog).
import { create } from "@bufbuild/protobuf";
import { fireEvent, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import {
  type Agent,
  AgentState,
  ReleaseAgentResponseSchema,
  ReleaseAllResponseSchema,
  StopScope,
} from "../src/gen/fort/v1/agent_service_pb.js";
import { agent, fakeFort, renderAt, typeInto } from "./support/stop_fixtures.js";

const ADMIN = [["system:admin", "global"], ["agents:stop", "global"]] as const;

async function releaseAll(agents: readonly Agent[], released: number) {
  renderAt("/", fakeFort({ agents, permissions: ADMIN, agentService: { releaseAll: () => create(ReleaseAllResponseSchema, { released }) } }));
  fireEvent.click(await screen.findByRole("button", { name: "Release global stop…" }));
  typeInto(/^Reason/, "incident closed");
  fireEvent.click(screen.getByRole("button", { name: "Release now" }));
}

describe("stop_release_all_without_agents", () => {
  it("offers release-all to an admin with zero agents, and reads released = 0", async () => {
    await releaseAll([], 0);
    expect(await screen.findByText("There was no global stop to release.")).toBeDefined();
    expect(screen.queryByText("Agents stopped individually stay stopped.")).toBeNull();
  });

  it("reads released = 1 with zero agents", async () => {
    await releaseAll([], 1);
    expect(await screen.findByText("The global stop is released.")).toBeDefined();
  });

  it("notes the agents that keep their own stop", async () => {
    const agents = [
      ...["a", "b", "c", "d", "e", "f"].map((n) => agent(n)),
      agent("g", { state: AgentState.STOPPED, stopScope: StopScope.AGENT }),
    ];
    await releaseAll(agents, 1);
    expect(await screen.findByText("The global stop is released.")).toBeDefined();
    expect(screen.getByText("Agents stopped individually stay stopped.")).toBeDefined();
  });

  it.each([
    [0, StopScope.UNSPECIFIED, "This agent had no stop of its own to release.", false],
    [1, StopScope.ALL, "This agent's stop is released.", true],
  ])("reads ReleaseAgent released = %i", async (released, otherScope, text, globalNote) => {
    // bot has its own stop, while running; `other` shows whether a global stop is on.
    const target = agent("bot", { state: AgentState.RUNNING, stopScope: StopScope.AGENT });
    const other = agent("other", { state: AgentState.STOPPED, stopScope: otherScope });
    renderAt(
      "/agents/ops/bot",
      fakeFort({ agents: [target, other], permissions: ADMIN, agentService: { releaseAgent: () => create(ReleaseAgentResponseSchema, { released }) } }),
    );
    fireEvent.click(await screen.findByRole("button", { name: "Release agent…" }));
    typeInto(/^Reason/, "checked");
    fireEvent.click(screen.getByRole("button", { name: "Release now" }));
    expect(await screen.findByText(text)).toBeDefined();
    expect(screen.queryByText("A global stop still applies.") !== null).toBe(globalNote);
  });

  it("shows no release control to a non-admin with zero agents", async () => {
    renderAt("/", fakeFort({ agents: [], permissions: [["agents:stop", "global"]] }));
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    fireEvent.click(screen.getByRole("button", { name: "Stop…" }));
    await screen.findByRole("dialog", { name: "Stop all agents" });
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryAllByRole("button", { name: /^Release/ })).toHaveLength(0);
  });
});
