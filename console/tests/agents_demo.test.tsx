import { lifetime } from "./support/session_fortd.js";
// Demo mode (`cargo xtask console dev`) through the real controls: Sara can stop an agent in her
// projects and nothing more; the `?demo-user=admin` admin can restart, stop all and release.
import { create } from "@bufbuild/protobuf";
import { createClient } from "@connectrpc/connect";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { createMemoryRouter } from "react-router";
import { afterEach, describe, expect, it } from "vitest";

import { demoSeed } from "../src/demo/seed.js";
import { demoTransport } from "../src/demo/services.js";
import { wireScopes } from "../src/demo/services-agents.js";
import { IdentityService, WhoAmIResponseSchema } from "../src/gen/fort/v1/identity_service_pb.js";
import { SystemService } from "../src/gen/fort/v1/system_service_pb.js";
import { ProjectSchema } from "../src/gen/fort/v1/project_service_pb.js";
import { AgentService } from "../src/gen/fort/v1/agent_service_pb.js";
import { ApprovalService, ApprovalState } from "../src/gen/fort/v1/approval_service_pb.js";
import { App } from "../src/shell/App.js";
import { typeInto } from "./support/stop_fixtures.js";

function renderDemo(path: string, user?: "admin") {
  window.history.replaceState(null, "", user ? "/?demo-user=admin" : "/");
  const seed = demoSeed(new Date());
  return render(
    <App transport={demoTransport(seed)} session={seed.session} lifetime={lifetime(seed.session)} routerFactory={(routes) => createMemoryRouter(routes, { initialEntries: [path] })} />,
  );
}

const closeDialog = () => { fireEvent.click(screen.getByText("Close", { selector: "button" })); };
const stopped = () => screen.queryAllByText("STOPPED").length;

afterEach(() => {
  window.history.replaceState(null, "", "/");
});

describe("agents_demo_mode", () => {
  it("as Sara: stop agent works; restart, stop all and release are not offered", async () => {
    renderDemo("/agents/platform-ops/sre-agent");
    fireEvent.click(await screen.findByRole("button", { name: "Stop agent" }));
    const dialog = await screen.findByRole("dialog", { name: "Stop platform-ops/sre-agent" });
    // Only sre-agent's own pending approval, which is what stopAgent refuses.
    expect(await within(dialog).findByText("1 pending approval will be refused")).toBeDefined();
    typeInto(/^Reason/, "checkout restarts look wrong");
    fireEvent.click(screen.getByRole("button", { name: "Stop agent now" }));
    expect(await screen.findByText(/platform-ops\/sre-agent is stopped/)).toBeDefined();
    closeDialog();
    await waitFor(() => { expect(stopped()).toBeGreaterThan(0); });
    expect(await screen.findByText(/Stop applied · checkout restarts look wrong/)).toBeDefined();
    expect(screen.queryByRole("button", { name: "Restart" })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Release/ })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Stop…" }));
    await screen.findByRole("dialog", { name: "Stop all agents" });
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByRole("button", { name: "Stop all agents now" })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Release/ })).toBeNull();
  });

  it("as the admin: restart recreate bumps the generation, in place keeps it", async () => {
    renderDemo("/agents/platform-ops/sre-agent", "admin");
    expect(await screen.findByText("14", { selector: "strong" })).toBeDefined();
    fireEvent.click(await screen.findByRole("button", { name: "Restart" }));
    fireEvent.click(await screen.findByRole("button", { name: "Restart now" }));
    expect(await screen.findByText("15", { selector: "strong" }, { timeout: 3_000 })).toBeDefined();
    closeDialog();
    fireEvent.click(screen.getByRole("button", { name: "More restart options" }));
    fireEvent.click(screen.getByRole("button", { name: "Restart in place" }));
    fireEvent.click(await screen.findByRole("button", { name: "Restart in place now" }));
    await screen.findByText(/The restart has started/);
    await new Promise((r) => setTimeout(r, 1_000));
    expect(screen.getByText("15", { selector: "strong" })).toBeDefined();
  });

  it("as the admin: stop all stops all seven, release global stop restores them", async () => {
    renderDemo("/agents", "admin");
    await waitFor(() => { expect(stopped()).toBe(1); });
    fireEvent.click(screen.getByRole("button", { name: "Stop…" }));
    await screen.findByRole("textbox", { name: /^Type "stop all"/ });
    typeInto(/^Reason/, "pausing everything for the demo");
    typeInto(/^Type "stop all"/, "stop all");
    fireEvent.click(await screen.findByRole("button", { name: "Stop all agents now" }));
    expect(await screen.findByText(/All agents are stopped: 7 agents affected/)).toBeDefined();
    closeDialog();
    await waitFor(() => { expect(stopped()).toBe(7); });

    fireEvent.click(screen.getByRole("button", { name: "Stop…" }));
    fireEvent.click(await screen.findByRole("button", { name: "Release global stop…" }));
    const release = await screen.findByRole("dialog", { name: "Release the global stop" });
    fireEvent.change(within(release).getByRole("textbox", { name: /^Reason/ }), { target: { value: "all clear" } });
    fireEvent.click(screen.getByRole("button", { name: "Release now" }));
    expect(await screen.findByText("The global stop is released.")).toBeDefined();
    expect(await screen.findByText("Agents stopped individually stay stopped.")).toBeDefined();
    await waitFor(() => { expect(stopped()).toBe(1); });
  });
});

describe("agents_demo_mode refusals", () => {
  it("refuses the stopped agents' approvals once", async () => {
    window.history.replaceState(null, "", "/?demo-user=admin");
    const transport = demoTransport(demoSeed(new Date()));
    const agents = createClient(AgentService, transport);
    const approvals = createClient(ApprovalService, transport);
    expect((await approvals.listApprovals({ states: [ApprovalState.PENDING] })).approvals).toHaveLength(3);
    // Stopping sre-agent refuses its one approval, as the stop dialog announced.
    await agents.stopAgent({ agentId: "agt_platform-ops_sre-agent", reason: "demo", requestId: crypto.randomUUID() });
    expect((await approvals.listApprovals({ states: [ApprovalState.PENDING] })).approvals).toHaveLength(2);
    const first = await agents.stopAll({ reason: "demo", requestId: crypto.randomUUID() });
    expect(first.approvalsRefused).toBe(2);
    expect((await approvals.listApprovals({ states: [ApprovalState.PENDING] })).approvals).toHaveLength(0);
    const refused = (await approvals.listApprovals({ states: [ApprovalState.REFUSED] })).approvals;
    expect(refused.map((a) => a.refusalReason)).toEqual(["agent_stopped", "global_stop", "global_stop"]);
    const second = await agents.stopAll({ reason: "again", requestId: crypto.randomUUID() });
    expect(second.approvalsRefused).toBe(0);
    expect((await createClient(SystemService, transport).getStats({})).approvalsPending).toBe(0);
    // The user is fixed per transport: navigating away from ?demo-user=admin changes nothing.
    window.history.replaceState(null, "", "/agents");
    expect((await createClient(IdentityService, transport).whoAmI({})).principal?.display).toBe("Dev Patel");
  });
});

describe("wireScopes", () => {
  it("maps name-form project scopes to ids and passes wire-form ones through", () => {
    const projects = [create(ProjectSchema, { id: "prj_7f3a", name: "billing" })];
    const user = create(WhoAmIResponseSchema, {
      effectivePermissions: [
        { permission: "agents:stop", scope: "project:billing" },
        { permission: "agents:stop", scope: "project:prj_7f3a" },
        { permission: "agents:read", scope: "global" },
        { permission: "agents:read", scope: "project:unknown" },
      ],
    });
    expect(wireScopes(user, projects).effectivePermissions.map((e) => e.scope)).toEqual(["project:prj_7f3a", "project:prj_7f3a", "global", "project:unknown"]);
  });
});
