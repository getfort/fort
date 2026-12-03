// Startup selection is confirmed by the protocol, never by output text or server state.
import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { type GetToolLogsResponse, GetToolLogsResponseSchema } from "../../src/gen/fort/v1/tool_service_pb.js";
import { Logs } from "../../src/pages/tools/Logs.js";
import { fakeFortd, renderAt } from "../projects/support.js";

const enc = (text: string) => new TextEncoder().encode(text);
const chunk = (text: string, selected = true) => create(GetToolLogsResponseSchema, {
  failedStartup: selected, part: { case: "chunk", value: enc(text) },
});
const heartbeat = (selected = true) => create(GetToolLogsResponseSchema, {
  failedStartup: selected, part: { case: "heartbeat", value: {} },
});

function fixture(rows: readonly GetToolLogsResponse[], fail = false) {
  const requests: { selected: boolean; follow: boolean; tail: number; id: string; since: boolean }[] = [];
  const f = fakeFortd({ tools: {
    async *getToolLogs(req) {
      await Promise.resolve();
      requests.push({ selected: req.failedStartup, follow: req.follow, tail: req.tailLines, id: req.toolServerId, since: req.since !== undefined });
      if (!req.failedStartup) { yield chunk("ordinary live output\n", false); return; }
      yield* rows;
      if (fail) throw new ConnectError("untrusted exception detail", Code.Unavailable);
    },
  } });
  renderAt("/tools", "/tools", () => <Logs serverId="ts_ops" name="ops" />, f.transport);
  return { ...f, requests };
}

function startup() {
  fireEvent.change(screen.getByRole("combobox", { name: "Log source" }), { target: { value: "startup" } });
}

it("startup_logs_request_is_finite_and_explicit", async () => {
  const f = fixture([chunk("captured failure\n")]);
  await screen.findByText("ordinary live output");
  startup();
  await screen.findByText("captured failure");
  expect(f.requests).toEqual([
    { selected: false, follow: true, tail: 200, id: "ts_ops", since: false },
    { selected: true, follow: false, tail: 200, id: "ts_ops", since: false },
  ]);
  expect(screen.queryByText("ordinary live output")).toBeNull();
  expect(screen.getByText("Captured output complete")).toBeTruthy();
});

describe("startup_logs_require_confirmation_on_every_response", () => {
  it.each([
    { rows: [chunk("healthy replacement output\n", false)] },
    { rows: [chunk("confirmed but incomplete\n"), chunk("wrong mode\n", false)] },
    { rows: [heartbeat(false)] },
    { rows: [create(GetToolLogsResponseSchema, { failedStartup: true })] },
  ])("refuses unconfirmed, mixed and unset responses before publishing", async ({ rows }) => {
    fixture(rows);
    await screen.findByText("ordinary live output");
    startup();
    await screen.findByText(/Startup output unavailable/);
    const view = screen.getByRole("log");
    expect(view.textContent).not.toMatch(/replacement|incomplete|wrong mode|ordinary live/);
    expect(screen.queryByText("Captured output complete")).toBeNull();
  });

  it.each([{ rows: [] }, { rows: [heartbeat()] }])("refuses a proof-free or heartbeat-only successful EOF", async ({ rows }) => {
    fixture(rows);
    await screen.findByText("ordinary live output");
    startup();
    await screen.findByText(/Startup output unavailable/);
    expect(screen.queryByText("No output in the confirmed capture.")).toBeNull();
  });
});

it("startup_logs_confirmed_empty_uses_server_framing", async () => {
  const header = "stdout: failed-startup revision=1 captured_at=123 exit_code=Some(1) truncated=false empty=true";
  fixture([chunk(header + "\n")]);
  await screen.findByText("ordinary live output");
  startup();
  await screen.findByText(header);
  expect(screen.getByText("Captured output complete")).toBeTruthy();
  // The marker is plain text; its contents were not needed to establish confirmation.
  expect(screen.queryByText("No output in the confirmed capture.")).toBeNull();
});

it("startup_logs_confirmed_zero_bytes_are_distinct_from_no_response", async () => {
  fixture([chunk("")]);
  await screen.findByText("ordinary live output");
  startup();
  await screen.findByText("No output in the confirmed capture.");
  expect(screen.getByText("Captured output complete")).toBeTruthy();
});

it("startup_logs_terminal_error_discards_pending_confirmed_bytes", async () => {
  fixture([chunk("not a complete capture\n")], true);
  await screen.findByText("ordinary live output");
  startup();
  await screen.findByText("Fort is unavailable. Try again.");
  expect(screen.queryByText("not a complete capture")).toBeNull();
  expect(screen.queryByText("untrusted exception detail")).toBeNull();
  expect(screen.queryByText("Captured output complete")).toBeNull();
});

it("con_010_startup_logs_text_only", async () => {
  // contract: CON-010
  const euro = enc("€\n");
  fixture([
    chunk("<img src=x onerror=alert(1)>\n<a href='https://evil.invalid'>link</a>\n\u202eevil\u202c\n\x1b]52;clipboard\x07\n"),
    create(GetToolLogsResponseSchema, { failedStartup: true, part: { case: "chunk", value: new Uint8Array([0xff, 0x0a, ...euro.slice(0, 1)]) } }),
    create(GetToolLogsResponseSchema, { failedStartup: true, part: { case: "chunk", value: euro.slice(1) } }),
  ]);
  await screen.findByText("ordinary live output");
  startup();
  await screen.findByText("Captured output complete");
  const view = screen.getByRole("log");
  expect(view.textContent).toContain("<img src=x onerror=alert(1)>");
  expect(view.textContent).toContain("<a href='https://evil.invalid'>link</a>");
  expect(view.textContent).toContain("\\u202eevil\\u202c");
  expect(view.textContent).toContain("\\u001b]52;clipboard\\u0007");
  expect(view.textContent).toContain("�");
  expect(view.textContent).toContain("€");
  expect(view.querySelector("img,a,[onerror]")).toBeNull();
});

it("startup_logs_preserve_completed_row_cap", async () => {
  fixture([chunk(Array.from({ length: 2_100 }, (_, n) => `row${String(n)}\n`).join(""))]);
  await screen.findByText("ordinary live output");
  startup();
  await screen.findByText("Captured output complete");
  const view = screen.getByRole("log");
  expect(within(view).queryByText("row99")).toBeNull();
  expect(within(view).getByText("row100")).toBeTruthy();
  expect(within(view).getByText("row2099")).toBeTruthy();
  // Only completed rows are bounded; SPA537 owns the separate partial-byte issue.
});

it("api_002_startup_logs_do_not_request_secrets", async () => {
  // contract: API-002
  const spies = [vi.spyOn(console, "log"), vi.spyOn(console, "warn"), vi.spyOn(console, "error")];
  try {
    const f = fixture([chunk("fixture-credential=[redacted]\n")]);
    await screen.findByText("ordinary live output");
    startup();
    await screen.findByText("fixture-credential=[redacted]");
    expect(f.calls).toEqual(["GetToolLogs", "GetToolLogs"]);
    for (const spy of spies) expect(spy.mock.calls.flat().join(" ")).not.toContain("fixture-credential");
  } finally { for (const spy of spies) spy.mockRestore(); }
});
