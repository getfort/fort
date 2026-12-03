// contract: API-002
// The console never shows or sends a secret value (owner decision D4, design/17 §1.2): every
// flow on the Projects, Tools and Providers pages reads metadata only, never calls an RPC that
// carries a secret, and offers no field to type one into.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { fireEvent, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ToolServerState } from "../../src/gen/fort/v1/tool_service_pb.js";
import ProjectsPage from "../../src/pages/projects/index.js";
import ProvidersPage from "../../src/pages/providers/index.js";
import ToolsPage from "../../src/pages/tools/index.js";
import { fakeFortd, renderAt, secret, toolServer } from "../projects/support.js";

const FORBIDDEN = ["PutToolSecret", "RegisterProvider", "RotateProvider", "DeleteToolSecret"];
const FAKE_SECRET = "sk-ant-FAKE-0000";

beforeEach(() => {
  vi.spyOn(crypto, "randomUUID").mockReturnValue("00000000-0000-4000-8000-000000000000");
});
afterEach(() => {
  vi.restoreAllMocks();
});

function noSecretFields() {
  expect(document.querySelector('input[type="password"], input[type="file"], textarea')).toBeNull();
  expect(document.body.textContent).not.toContain(FAKE_SECRET);
}

describe("api_002_console_never_shows_secret_values", () => {
  it("tools: details, logs, restart and secrets call no secret-carrying RPC", async () => {
    const { transport, calls } = fakeFortd({
      // A response carrying an unexpected value field: the console must never show it.
      secrets: [{ ...secret("OPS_API_TOKEN"), value: FAKE_SECRET } as unknown as ReturnType<typeof secret>],
      tools: {
        async *getToolLogs() {
          await Promise.resolve();
          yield { part: { case: "chunk", value: new TextEncoder().encode("started\n") } };
        },
        restartTool: () => ({ toolServer: toolServer("ops", { state: ToolServerState.STARTING }) }),
      },
    });
    renderAt("/tools", "/tools?server=ts_ops", ToolsPage, transport);
    const detail = await screen.findByRole("region", { name: /Tool server .*ops/ });
    fireEvent.click(within(detail).getByRole("button", { name: "Show logs" }));
    await screen.findByText("started");
    fireEvent.click(within(detail).getByRole("button", { name: "Restart…" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Restart" }));
    await within(dialog).findByText(/STARTING|starting/i);
    await screen.findByText("OPS_API_TOKEN");
    expect(screen.getAllByText(/fort tool secret set/).length).toBeGreaterThan(0);
    noSecretFields();
    expect(calls.filter((c) => FORBIDDEN.includes(c))).toEqual([]);
  });

  it("providers: details and delete call no secret-carrying RPC", async () => {
    const { transport, calls } = fakeFortd({ providerImpl: { deleteProvider: () => ({}) } });
    renderAt("/providers", "/providers?provider=prj_ops/anthropic", ProvidersPage, transport);
    const detail = await screen.findByRole("region", { name: /Provider .*anthropic/ });
    expect(within(detail).getByText(/fort provider rotate anthropic/)).toBeTruthy();
    expect(within(detail).getByText("ANTHROPIC_API_KEY")).toBeTruthy();
    fireEvent.click(within(detail).getByRole("button", { name: "Delete…" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByRole("textbox"), { target: { value: "anthropic" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete provider" }));
    await vi.waitFor(() => { expect(calls).toContain("DeleteProvider"); });
    noSecretFields();
    expect(calls.filter((c) => FORBIDDEN.includes(c))).toEqual([]);
  });

  it("projects: list and detail", async () => {
    const { transport, calls } = fakeFortd();
    renderAt("/projects", "/projects?project=ops", ProjectsPage, transport);
    await screen.findByRole("region", { name: "Project ops" });
    noSecretFields();
    expect(calls.filter((c) => FORBIDDEN.includes(c))).toEqual([]);
  });

  it("no page's code names a secret-carrying RPC", () => {
    for (const folder of ["projects", "tools", "providers"]) {
      const dir = join("src/pages", folder); // vitest runs in console/
      for (const file of readdirSync(dir).filter((f) => /\.tsx?$/.test(f))) {
        const src = readFileSync(join(dir, file), "utf8");
        expect(src, `${folder}/${file}`).not.toMatch(/putToolSecret|registerProvider|rotateProvider|deleteToolSecret/);
      }
    }
  });
});
