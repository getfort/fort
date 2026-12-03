import { lifetime } from "./support/session_fortd.js";
// The shell (M22c Goal, design/17 §2.4–§2.6, §3.5): every route renders its page inside
// the frame, the sidebar and top bar show the session's data, and the stop control keeps
// working while another dialog is open.
import { create } from "@bufbuild/protobuf";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { createMemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";

import { demoTransport } from "../src/demo/services.js";
import { demoSeed } from "../src/demo/seed.js";
import { Dialog } from "../src/design/index.js";
import { GetRuntimeInfoResponseSchema } from "../src/gen/fort/v1/system_service_pb.js";
import { App } from "../src/shell/App.js";
import type { BannerState } from "../src/shell/banner.js";
import { runtimePill } from "../src/shell/TopBar.js";

const seed = demoSeed(new Date("2026-11-03T12:06:00Z"));

function renderAt(path: string, banner?: BannerState) {
  return render(
    <App
      transport={demoTransport(seed)}
      session={seed.session} lifetime={lifetime(seed.session)}
      {...(banner ? { banner } : {})}
      routerFactory={(routes) => createMemoryRouter(routes, { initialEntries: [path] })}
    />,
  );
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("shell", () => {
  it.each([
    ["/", "Overview"],
    ["/agents", "Agents"],
    ["/agents/platform-ops/sre-agent", "sre-agent"],
  ])("%s renders the %s page inside the shell", async (path, title) => {
    renderAt(path);
    expect(await screen.findByRole("heading", { level: 1, name: title })).toBeDefined();
    expect(screen.getByRole("navigation", { name: "Console" })).toBeDefined();
    expect(screen.getByRole("button", { name: "Stop…" })).toBeDefined();
  });

  it.each([
    ["/tools", "Tools"],
    ["/projects", "Projects"],
    ["/providers", "Providers"],
  ])("%s renders the %s page (M22h) inside the shell", async (path, title) => {
    renderAt(path);
    expect(await screen.findByRole("heading", { level: 1, name: title })).toBeDefined();
    expect(await screen.findByRole("table", { name: path === "/tools" ? "Tool servers" : title })).toBeDefined();
    expect(screen.getByRole("navigation", { name: "Console" })).toBeDefined();
    expect(screen.getByRole("button", { name: "Stop…" })).toBeDefined();
  });

  it("/policy renders the Policy page inside the shell", async () => {
    renderAt("/policy");
    expect(await screen.findByRole("heading", { level: 1, name: "Policy" })).toBeDefined();
    expect(await screen.findByRole("button", { name: "Choose folder…" })).toBeDefined();
    expect(screen.getByRole("navigation", { name: "Console" })).toBeDefined();
    expect(screen.getByRole("button", { name: "Stop…" })).toBeDefined();
  });

  it("/access renders the Access page inside the shell", async () => {
    renderAt("/access");
    expect(await screen.findByRole("heading", { level: 1, name: "Access" })).toBeDefined();
    expect(await screen.findByText(/You can't view access/)).toBeDefined();
    expect(screen.getByRole("navigation", { name: "Console" })).toBeDefined();
    expect(screen.getByRole("button", { name: "Stop…" })).toBeDefined();
  });

  it.each([
    ["/ledger", "Ledger", "Verify all readable streams"],
    ["/system", "System", "Escape test"],
  ])("%s renders the %s page inside the shell", async (path, title, marker) => {
    renderAt(path);
    expect(await screen.findByRole("heading", { level: 1, name: title })).toBeDefined();
    expect((await screen.findAllByText(marker)).length).toBeGreaterThan(0);
    expect(screen.getByRole("navigation", { name: "Console" })).toBeDefined();
    expect(screen.getByRole("button", { name: "Stop…" })).toBeDefined();
  });

  it.each(["/approvals", "/approvals/apr_01JCK7Q3"])("%s renders the Approvals page (M22e) inside the shell", async (path) => {
    renderAt(path);
    expect(await screen.findByRole("heading", { level: 1, name: "Approvals" })).toBeDefined();
    expect(await screen.findByRole("list", { name: "Pending approvals" })).toBeDefined();
    expect(screen.getByRole("navigation", { name: "Console" })).toBeDefined();
  });

  it("shows the breadcrumbs of a detail route", async () => {
    renderAt("/agents/platform-ops/sre-agent");
    const crumbs = screen.getByRole("navigation", { name: "Breadcrumb" });
    await screen.findByRole("heading", { level: 1, name: "sre-agent" });
    expect(crumbs.textContent).toBe("prod-eu-1Agentsplatform-opssre-agent");
  });

  it("shows Not found for an unknown path", async () => {
    renderAt("/nope");
    expect(await screen.findByRole("heading", { level: 1, name: "Not found" })).toBeDefined();
  });

  it("fills the sidebar and top bar from the API", async () => {
    renderAt("/");
    const sidebar = screen.getByRole("complementary");
    expect(within(sidebar).getByText("prod-eu-1")).toBeDefined();
    expect(await within(sidebar).findByText("fortd 0.1.0")).toBeDefined();
    expect(await within(sidebar).findByText("sara@acme.io")).toBeDefined();
    expect(within(sidebar).getByText("approver + operator")).toBeDefined();
    expect(within(sidebar).getByText("platform-ops, billing")).toBeDefined();
    expect(await within(sidebar).findByText("3")).toBeDefined();
    expect(await screen.findByText("Runtime connected · governed · OpenShell v0.1.9 · docker")).toBeDefined();
  });

  it("opens the stop dialog, also while another dialog is open", async () => {
    const showModal = vi.fn();
    Object.defineProperty(HTMLDialogElement.prototype, "showModal", { value: showModal, configurable: true });
    renderAt("/");
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    // Another dialog, as a page would open one.
    render(
      <Dialog open title="Some other dialog" onClose={() => undefined}>
        x
      </Dialog>,
    );
    const stop = screen.getByRole("button", { name: "Stop…" });
    for (let el: Element | null = stop; el !== null; el = el.parentElement) {
      expect(el.hasAttribute("inert")).toBe(false);
      expect(el.getAttribute("aria-hidden")).not.toBe("true");
    }
    act(() => {
      fireEvent.click(stop);
    });
    expect(screen.getByRole("dialog", { name: "Stop all agents" })).toBeDefined();
    expect(screen.getAllByRole("dialog")).toHaveLength(2);
    expect(showModal).not.toHaveBeenCalled();
  });

  it("keeps the stop control in the dialog's Tab order", async () => {
    renderAt("/");
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    render(
      <Dialog open title="Other" onClose={() => undefined}>
        <button type="button">only</button>
      </Dialog>,
    );
    const dialog = screen.getByRole("dialog", { name: "Other" });
    const close = screen.getByRole("button", { name: "Close" });
    const stop = screen.getByRole("button", { name: "Stop…" });
    // The ring is [Close, only, Stop…]: Shift+Tab from the first reaches the stop control,
    // and Tab from the stop control wraps back into the dialog.
    close.focus();
    fireEvent.keyDown(dialog, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(stop);
    fireEvent.keyDown(dialog, { key: "Tab" });
    expect(document.activeElement).toBe(close);
  });

  it("closes the topmost dialog with Escape even when focus is on the stop control", async () => {
    renderAt("/");
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    let open = true;
    const { rerender } = render(
      <Dialog open={open} title="Other" onClose={() => { open = false; }}>
        x
      </Dialog>,
    );
    expect(screen.getByRole("dialog", { name: "Other" }).hasAttribute("aria-modal")).toBe(false);
    screen.getByRole("button", { name: "Stop…" }).focus();
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });
    expect(open).toBe(false);
    rerender(
      <Dialog open={open} title="Other" onClose={() => undefined}>
        x
      </Dialog>,
    );
    expect(screen.queryByRole("dialog", { name: "Other" })).toBeNull();
  });

  it("shows the session banner", async () => {
    renderAt("/", { kind: "expiring", msLeft: 4 * 60_000 });
    expect(await screen.findByText("Your session ends in 4 min. Save your work and sign in again.")).toBeDefined();
  });

  it("shows 'session changed' after a CSRF refusal", async () => {
    renderAt("/", { kind: "changed" });
    expect(await screen.findByText("Your session changed; reload.")).toBeDefined();
  });
});

describe("runtimePill", () => {
  const info = (fields: Parameters<typeof create<typeof GetRuntimeInfoResponseSchema>>[1]) =>
    create(GetRuntimeInfoResponseSchema, fields);
  it("reads governed, not governed, disconnected and unavailable", () => {
    expect(runtimePill(info({ connected: true, governed: true, gatewayVersion: "0.1.9", computeDriver: "docker" }), false)).toEqual({
      tone: "allow",
      text: "Runtime connected · governed · OpenShell v0.1.9 · docker",
    });
    expect(runtimePill(info({ connected: true, governed: false }), false).tone).toBe("ask");
    expect(runtimePill(info({ connected: false }), false)).toEqual({ tone: "deny", text: "Runtime disconnected" });
    expect(runtimePill(undefined, true)).toEqual({ tone: "deny", text: "Runtime status unavailable" });
  });
});
