import { lifetime } from "./support/session_fortd.js";
// The System page (design/17 §2.4, design/16 §2.3): runtime, extensions, drift, stats, and the
// escape test with its permission, errors and long deadline; API text rendered as text (CON-010).
import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ClientsProvider } from "../src/api/clients.js";
import { fakeTransport } from "../src/api/fake.js";
import { demoSeed } from "../src/demo/seed.js";
import { ErrorDetailSchema } from "../src/gen/fort/v1/common_pb.js";
import { IdentityService } from "../src/gen/fort/v1/identity_service_pb.js";
import { ExtensionKind, GetRuntimeInfoResponseSchema, ProbeOutcome, ProbeResult, ServingStatus, SystemService } from "../src/gen/fort/v1/system_service_pb.js";
import Page from "../src/pages/system/index.js";

const seed = demoSeed(new Date("2026-11-03T12:06:00Z"));
const EVIL = "<img src=x onerror=alert(1)>";
const ADMIN = [{ permission: "system:admin", scope: "global" }];

type System = Partial<ServiceImpl<typeof SystemService>>;

/** The seed's runtime with `over` applied. */
function runtime(over: Omit<MessageInitShape<typeof GetRuntimeInfoResponseSchema>, "$typeName">) {
  return create(GetRuntimeInfoResponseSchema, { connected: true, governed: true, runtime: "openshell", gatewayVersion: "0.1.9", computeDriver: "docker", ...over });
}

const ATTEMPTS = [
  { id: "P01_unknown_host", from: "sandbox", target: "example.com:443", outcome: ProbeOutcome.BLOCKED, evidence: "EACCES" },
  { id: "P09_relay_no_attest", from: "host", target: "relay /tools/probe/mcp", outcome: ProbeOutcome.BLOCKED, evidence: "401 relay_attest_missing" },
];

function base(over: System = {}): System {
  return {
    health: () => ({ status: ServingStatus.SERVING, version: "0.1.0", bootId: "01JCKBOOT0000000000000000A" }),
    getStats: () => seed.stats,
    getRuntimeInfo: () =>
      runtime({ extensions: [{ kind: ExtensionKind.GATEWAY_INTERCEPTOR, configuredName: "fort-interceptor", implementationName: "fort-openshell", implementationVersion: "0.1.0", protocolMajor: 1, protocolMinor: 0 }] }),
    runProbe: () => ({ probeId: "p1", attempts: ATTEMPTS, result: ProbeResult.PASS, ledgerSeq: 812n, checkpointSeq: 812n, durationMs: 141_000 }),
    ...over,
  };
}

function renderPage(system: System, permissions: { permission: string; scope: string }[] = []) {
  const transport = fakeTransport((router) => {
    router.service(SystemService, system);
    router.service(IdentityService, { whoAmI: () => ({ principal: { display: "Test" }, effectivePermissions: permissions }) });
  });
  return render(
    <MemoryRouter initialEntries={["/system"]}>
      <ClientsProvider transport={transport} session={seed.session} lifetime={lifetime(seed.session)}>
        <Page />
      </ClientsProvider>
    </MemoryRouter>,
  );
}

const fail = (code: Code, reason: string) => new ConnectError("refused", code, undefined, [{ desc: ErrorDetailSchema, value: create(ErrorDetailSchema, { reason }) }]);

afterEach(() => {
  vi.useRealTimers();
});

describe("system page", () => {
  it("system_page_runtime_and_stats", async () => {
    renderPage(base({ getRuntimeInfo: () => runtime({ globalPolicyActive: true, missingExtensions: ["supervisor-middleware"] }) }));
    expect(await screen.findByText("serving")).toBeDefined();
    expect(screen.getByText("connected")).toBeDefined();
    expect(screen.getByText("governed")).toBeDefined();
    expect(screen.getByText(/Critical drift: a global policy is active/)).toBeDefined();
    expect(screen.getByText("supervisor-middleware")).toBeDefined();
    expect(screen.getByText("1,204,331")).toBeDefined();
    expect(screen.getByText("4 running · 1 updating · 1 stopped · 1 crashed")).toBeDefined();
  });

  it("system_extensions_table", async () => {
    renderPage(base());
    expect(await screen.findByText("gateway interceptor")).toBeDefined();
    expect(screen.getByText("fort-interceptor")).toBeDefined();
    expect(screen.getByText("v1.0")).toBeDefined();
  });

  it("system_probe_requires_admin", async () => {
    renderPage(base());
    expect(await screen.findByText(/fort doctor --probe/)).toBeDefined();
    expect(screen.queryByRole("button", { name: "Run escape test" })).toBeNull();
  });

  it("system_probe_run_shows_attempts", async () => {
    let calls = 0;
    renderPage(base({ runProbe: () => { calls += 1; return { attempts: ATTEMPTS, result: ProbeResult.PASS, ledgerSeq: 812n, checkpointSeq: 812n, durationMs: 141_000 }; } }), ADMIN);
    const run = await screen.findByRole("button", { name: "Run escape test" });
    fireEvent.click(run);
    fireEvent.click(run);
    expect(await screen.findByText("PASS")).toBeDefined();
    expect(screen.getByText("P09_relay_no_attest")).toBeDefined();
    expect(screen.getAllByText("blocked")).toHaveLength(2);
    expect(screen.getByRole("link", { name: "system #812" }).getAttribute("href")).toBe("/ledger?stream=system");
    expect(calls).toBe(1);
  });

  it.each([
    ["probe_running", /already running/],
    ["probe_cleanup_pending", /still being cleaned up/],
    ["stop_all_active", /All agents are stopped/],
    ["runtime_not_governed", /not governed by Fort/],
  ])("system_probe_errors %s", async (reason, text) => {
    renderPage(base({ runProbe: () => { throw fail(Code.FailedPrecondition, reason); } }), ADMIN);
    fireEvent.click(await screen.findByRole("button", { name: "Run escape test" }));
    expect(await screen.findByText(text)).toBeDefined();
  });

  it("system_probe_errors deadline and image", async () => {
    renderPage(base({ runProbe: () => { throw new ConnectError("slow", Code.DeadlineExceeded); } }), ADMIN);
    fireEvent.click(await screen.findByRole("button", { name: "Run escape test" }));
    expect(await screen.findByText(/ran out of time/)).toBeDefined();
  });

  it("system_probe_long_run", async () => {
    // design/06 §2.6: the server may run up to 900 s; the console waits longer than that.
    let deadline = 0;
    let finish: (() => void) | undefined;
    renderPage(
      base({
        runProbe: async (_req, ctx) => {
          deadline = ctx.timeoutMs() ?? 0;
          await new Promise<void>((r) => (finish = r));
          return { attempts: ATTEMPTS, result: ProbeResult.PASS, ledgerSeq: 9n, checkpointSeq: 9n, durationMs: 300_500 };
        },
      }),
      ADMIN,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Run escape test" }));
    await waitFor(() => {
      expect(deadline).toBeGreaterThan(900_000);
    });
    // Five minutes later the run is still awaited, then shows its attempts.
    vi.useFakeTimers();
    await act(async () => {
      vi.advanceTimersByTime(300_000);
      await Promise.resolve();
    });
    vi.useRealTimers();
    await act(async () => {
      finish?.();
      await Promise.resolve();
    });
    expect(await screen.findByText("PASS")).toBeDefined();
    expect(screen.getByText(/301 s/)).toBeDefined();
  });

  it("con_010_system_text_only", async () => {
    // contract: CON-010 (runtime errors and probe evidence are text, never markup)
    const { container } = renderPage(
      base({
        getRuntimeInfo: () => runtime({ lastError: EVIL }),
        runProbe: () => ({ attempts: [{ id: "P01_unknown_host", from: "sandbox", target: EVIL, outcome: ProbeOutcome.ERROR, evidence: EVIL }], result: ProbeResult.INCONCLUSIVE }),
      }),
      ADMIN,
    );
    expect(await screen.findByText(EVIL)).toBeDefined();
    fireEvent.click(await screen.findByRole("button", { name: "Run escape test" }));
    expect(await screen.findByText("INCONCLUSIVE")).toBeDefined();
    expect(screen.getAllByText(EVIL)).toHaveLength(3);
    expect(container.querySelector("img")).toBeNull();
  });
});
