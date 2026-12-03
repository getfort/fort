// The Tools page: restart is one request per dialog, logs and restart need tools:manage, and
// the log stream ends when the panel closes.
import { fireEvent, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ToolServerState } from "../../src/gen/fort/v1/tool_service_pb.js";
import ToolsPage from "../../src/pages/tools/index.js";
import { fakeFortd, project, renderAt, secret, toolServer, whoAmI } from "../projects/support.js";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("tools page", () => {
  it("a double click on Restart sends one request id", async () => {
    const ids: string[] = [];
    const { transport } = fakeFortd({
      tools: {
        restartTool: (req) => {
          ids.push(req.requestId);
          return { toolServer: toolServer("ops", { state: ToolServerState.STARTING }) };
        },
      },
    });
    renderAt("/tools", "/tools?server=ts_ops", ToolsPage, transport);
    const detail = await screen.findByRole("region", { name: /Tool server .*ops/ });
    fireEvent.click(within(detail).getByRole("button", { name: "Restart…" }));
    const dialog = await screen.findByRole("dialog");
    const restart = within(dialog).getByRole("button", { name: "Restart" });
    fireEvent.click(restart);
    fireEvent.click(restart);
    await within(dialog).findByText("STARTING");
    expect(new Set(ids).size).toBe(1);
  });

  it("hides logs and restart without tools:manage in the server's project", async () => {
    const { transport } = fakeFortd({ me: whoAmI("project:prj_other") });
    renderAt("/tools", "/tools?server=ts_ops", ToolsPage, transport);
    const detail = await screen.findByRole("region", { name: /Tool server .*ops/ });
    expect(within(detail).getByText(/need tools:manage/)).toBeTruthy();
    expect(within(detail).queryByRole("button", { name: "Show logs" })).toBeNull();
    expect(within(detail).queryByRole("button", { name: "Restart…" })).toBeNull();
  });

  it("Set by shows the actor id when Fort sends no display name", async () => {
    // fortd's ListToolSecrets fills createdBy.id and leaves display empty (convert/tool_secrets.rs).
    const { transport } = fakeFortd({
      secrets: [
        secret("OPS_API_TOKEN", { createdBy: { id: "usr_01JD", display: "" } }),
        secret("REGISTRY_LOGIN", { createdBy: { id: "usr_01JE", display: "Dana Ito" } }),
      ],
    });
    renderAt("/tools", "/tools?project=prj_ops", ToolsPage, transport);
    const secrets = await screen.findByRole("region", { name: "Secrets in ops" });
    expect(await within(secrets).findByText("usr_01JD")).toBeTruthy();
    expect(within(secrets).getByText("Dana Ito")).toBeTruthy();
  });

  it("switching projects never shows the previous project's secrets", async () => {
    const { transport } = fakeFortd({
      projects: [project("ops"), project("billing")],
      tools: {
        async listToolSecrets(req, ctx) {
          if (req.project === "prj_ops") return { secrets: [secret("OPS_API_TOKEN")] };
          await new Promise<void>((resolve) => { ctx.signal.addEventListener("abort", () => { resolve(); }, { once: true }); });
          return { secrets: [] };
        },
      },
    });
    renderAt("/tools", "/tools?project=prj_ops", ToolsPage, transport);
    await screen.findByText("OPS_API_TOKEN");
    fireEvent.change(await screen.findByLabelText("Project"), { target: { value: "prj_billing" } });
    const billing = await screen.findByRole("region", { name: "Secrets in billing" });
    expect(within(billing).queryByText("OPS_API_TOKEN")).toBeNull();
    expect(within(billing).queryByText(/OPS_API_TOKEN/)).toBeNull();
    expect(within(billing).getByText("Loading…")).toBeTruthy();
  });

  it("Load more works again after the filter changes during a continuation", async () => {
    // 26 servers per project, one per page: the first batch stops at 25.
    const servers = (p: string) => Array.from({ length: 26 }, (_, i) => toolServer(`${p}${String(i).padStart(2, "0")}`, { id: `ts_${p}${String(i)}`, projectId: p }));
    const all = { prj_a: servers("prj_a"), prj_b: servers("prj_b") };
    const { transport } = fakeFortd({
      projects: [project("a"), project("b")],
      tools: {
        async listToolServers(req, ctx) {
          const rows = req.project === "prj_b" ? all.prj_b : all.prj_a;
          const at = req.pageToken === "" ? 0 : Number(req.pageToken);
          // The continuation of project a never answers.
          if (req.project !== "prj_b" && at === 25) await new Promise<void>((resolve) => { ctx.signal.addEventListener("abort", () => { resolve(); }, { once: true }); });
          return { toolServers: rows.slice(at, at + 1), nextPageToken: at + 1 < rows.length ? String(at + 1) : "" };
        },
      },
    });
    renderAt("/tools", "/tools?project=prj_a", ToolsPage, transport);
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
    fireEvent.change(await screen.findByLabelText("Project"), { target: { value: "prj_b" } });
    const more = await screen.findByRole("button", { name: "Load more" });
    await vi.waitFor(() => { expect(more.hasAttribute("disabled")).toBe(false); });
    expect(screen.getByText("Showing 25 tool servers so far.")).toBeTruthy();
  });

  it("logs follow the newest line, stop when the reader scrolls up, and resume at the bottom", async () => {
    const gates: (() => void)[] = [];
    const next = () => new Promise<void>((resolve) => { gates.push(resolve); });
    const { transport } = fakeFortd({
      tools: {
        async *getToolLogs() {
          await next();
          yield { part: { case: "chunk", value: new TextEncoder().encode(Array.from({ length: 200 }, (_, i) => `line ${String(i)}\n`).join("")) } };
          await next();
          yield { part: { case: "chunk", value: new TextEncoder().encode("after scroll\n") } };
          await next();
          yield { part: { case: "chunk", value: new TextEncoder().encode("at bottom again\n") } };
          await next();
        },
      },
    });
    renderAt("/tools", "/tools?server=ts_ops", ToolsPage, transport);
    const detail = await screen.findByRole("region", { name: /Tool server .*ops/ });
    fireEvent.click(within(detail).getByRole("button", { name: "Show logs" }));
    const log = await screen.findByRole("log");
    // jsdom has no layout: give the panel a size and a writable scroll position.
    let height = 4_000;
    Object.defineProperty(log, "scrollHeight", { get: () => height, configurable: true });
    Object.defineProperty(log, "clientHeight", { value: 300, configurable: true });
    Object.defineProperty(log, "scrollTop", { value: 0, writable: true, configurable: true });
    await vi.waitFor(() => { expect(gates.length).toBe(1); });
    gates[0]?.();
    await within(log).findByText("line 199");
    expect(log.scrollTop).toBe(4_000);
    // The reader scrolls up: a new line doesn't move the view.
    log.scrollTop = 1_000;
    fireEvent.scroll(log);
    height = 4_020;
    await vi.waitFor(() => { expect(gates.length).toBe(2); });
    gates[1]?.();
    await within(log).findByText("after scroll");
    expect(log.scrollTop).toBe(1_000);
    // Back at the bottom: following resumes.
    log.scrollTop = 4_020 - 300;
    fireEvent.scroll(log);
    height = 4_040;
    await vi.waitFor(() => { expect(gates.length).toBe(3); });
    gates[2]?.();
    await within(log).findByText("at bottom again");
    expect(log.scrollTop).toBe(4_040);
  });

  it("closing the logs cancels the stream", async () => {
    let aborted = false;
    const { transport } = fakeFortd({
      tools: {
        async *getToolLogs(_req, ctx) {
          yield { part: { case: "chunk", value: new TextEncoder().encode("one\n") } };
          await new Promise<void>((resolve) => {
            ctx.signal.addEventListener("abort", () => { aborted = true; resolve(); }, { once: true });
          });
        },
      },
    });
    renderAt("/tools", "/tools?server=ts_ops", ToolsPage, transport);
    const detail = await screen.findByRole("region", { name: /Tool server .*ops/ });
    fireEvent.click(within(detail).getByRole("button", { name: "Show logs" }));
    await screen.findByText("one");
    fireEvent.click(within(detail).getByRole("button", { name: "Hide logs" }));
    await vi.waitFor(() => { expect(aborted).toBe(true); });
    expect(screen.queryByRole("log")).toBeNull();
  });
});
