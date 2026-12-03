// contract: API-002
// AUTH-002, API-002 (design/17 §2.4): an issued token is shown once, in the one-time dialog with a
// copy button. After "I've saved it" it is in no element, no attribute, no storage, the URL and
// no console output, and the token list shows only its prefix.
import { create } from "@bufbuild/protobuf";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { type TokenInfo, TokenInfoSchema } from "../src/gen/fort/v1/identity_service_pb.js";
import { accessFort, dialog, expandAccount, openTab, renderAt } from "./support/access_fort.js";

const SECRET = "fort_demo_qwertyzzsecretpartthatmustvanish";
const PREFIX = "fort_demo_qwerty";

/** Every place the secret must not be once the dialog is closed. */
function expectGone(): void {
  expect(document.body.innerHTML).not.toContain(SECRET);
  expect(document.body.textContent).not.toContain(SECRET);
  expect(window.location.href).not.toContain(SECRET);
  for (const store of [localStorage, sessionStorage]) {
    for (let i = 0; i < store.length; i += 1) {
      const key = store.key(i) ?? "";
      expect(`${key}=${store.getItem(key) ?? ""}`).not.toContain(SECRET);
    }
  }
}

afterEach(() => {
  vi.restoreAllMocks();
  localStorage.clear();
  sessionStorage.clear();
});

describe("api_002_console_token_shown_once", () => {
  it("shows the token once with a copy button, then forgets it; the list keeps only the prefix", { timeout: 30_000 }, async () => {
    const writeText = vi.fn((text: string) => Promise.resolve(text.length));
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    const logs = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m));
    const tokens: TokenInfo[] = [create(TokenInfoSchema, { id: "tok_1", principalId: "sa_deployer", prefix: "fort_demo_abcdef", description: "ci" })];
    const transport = accessFort({
      identity: {
        listTokens: (req) => ({ tokens: tokens.filter((t) => t.principalId === req.principalId) }),
        issueToken: (req) => {
          const info = create(TokenInfoSchema, { id: "tok_new", principalId: req.serviceAccountId, prefix: PREFIX, description: req.description });
          tokens.push(info);
          return { info, token: SECRET };
        },
      },
    });
    renderAt("/access?tab=accounts", transport);

    // Before: the list shows prefixes only.
    await expandAccount("deployer");
    expect(await screen.findByText("fort_demo_abcdef")).toBeDefined();
    expect(document.body.innerHTML).not.toContain(SECRET);

    fireEvent.click(screen.getByRole("button", { name: "Issue token…" }));
    const form = await dialog("Issue a token");
    fireEvent.change(form.getByRole("textbox", { name: /^Description/ }), { target: { value: "release pipeline" } });
    fireEvent.click(form.getByRole("button", { name: "Issue token" }));

    // Once: one text node in the one-time dialog, in no attribute anywhere.
    const once = await dialog("Copy this token now");
    expect(screen.getAllByText(SECRET)).toHaveLength(1);
    expect(once.getByText(SECRET)).toBeDefined();
    expect(once.getByText(/won't be shown again/)).toBeDefined();
    for (const el of Array.from(document.querySelectorAll("*"))) {
      for (const attr of Array.from(el.attributes)) expect(attr.value).not.toContain(SECRET);
    }
    fireEvent.click(once.getByRole("button", { name: "Copy" }));
    await waitFor(() => { expect(writeText).toHaveBeenCalledWith(SECRET); });
    expect(await once.findByRole("button", { name: "Copied" })).toBeDefined();

    fireEvent.click(once.getByRole("button", { name: "I've saved it" }));
    await waitFor(() => { expect(screen.queryByRole("dialog")).toBeNull(); });
    expectGone();

    // The list now has the new token, by prefix.
    expect(await screen.findByText(PREFIX)).toBeDefined();
    expectGone();

    // Collapse, reopen, open the issue form again: still only the prefix, never the secret.
    fireEvent.click(screen.getByRole("button", { name: /^deployer.*hide tokens/ }));
    await expandAccount("deployer");
    expect(await screen.findByText(PREFIX)).toBeDefined();
    await openTab("Principals");
    await openTab("Service accounts");
    await expandAccount("deployer");
    await screen.findByText(PREFIX);
    fireEvent.click(screen.getByRole("button", { name: "Issue token…" }));
    await dialog("Issue a token");
    expectGone();

    for (const call of setItem.mock.calls) expect(call.join(" ")).not.toContain(SECRET);
    for (const spy of logs) for (const call of spy.mock.calls) expect(call.map(String).join(" ")).not.toContain(SECRET);
  });

  it("keeps the issue dialog open while IssueToken is in flight, so the answer's secret is still shown", { timeout: 30_000 }, async () => {
    let answer: (() => void) | undefined;
    const transport = accessFort({
      identity: {
        issueToken: (req) =>
          new Promise((resolve) => {
            answer = () => {
              resolve({ info: create(TokenInfoSchema, { id: "tok_new", principalId: req.serviceAccountId, prefix: PREFIX }), token: SECRET });
            };
          }),
      },
    });
    renderAt("/access?tab=accounts", transport);
    await expandAccount("deployer");
    fireEvent.click(await screen.findByRole("button", { name: "Issue token…" }));
    const form = await dialog("Issue a token");
    fireEvent.click(form.getByRole("button", { name: "Issue token" }));
    await form.findByRole("button", { name: "Issuing…" });

    // Escape, the close button and Cancel all leave it open while the call is pending.
    fireEvent.keyDown(document, { key: "Escape" });
    fireEvent.click(form.getByRole("button", { name: "Close" }));
    const cancel = form.getByRole("button", { name: "Cancel" });
    expect((cancel as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(cancel);
    expect(screen.getByRole("dialog", { name: "Issue a token" })).toBeDefined();

    await waitFor(() => { expect(answer).toBeDefined(); });
    answer?.();
    const once = await dialog("Copy this token now");
    expect(once.getByText(SECRET)).toBeDefined();
  });

  it("keeps the one-time dialog when the WhoAmI re-read fails: re-reads wait until it closes", { timeout: 30_000 }, async () => {
    let issued = false;
    let readsAfterIssue = 0;
    const transport = accessFort({
      identity: {
        whoAmI: () => {
          if (issued) {
            readsAfterIssue += 1;
            throw new Error("fortd unreachable");
          }
          return { principal: { id: "usr_ada", display: "Ada Stone" }, effectivePermissions: ["identities:read", "identities:manage"].map((permission) => ({ permission, scope: "global" })) };
        },
        issueToken: (req) => {
          issued = true;
          return { info: create(TokenInfoSchema, { id: "tok_new", principalId: req.serviceAccountId, prefix: PREFIX }), token: SECRET };
        },
      },
    });
    renderAt("/access?tab=accounts", transport);
    await expandAccount("deployer");
    fireEvent.click(await screen.findByRole("button", { name: "Issue token…" }));
    fireEvent.click((await dialog("Issue a token")).getByRole("button", { name: "Issue token" }));
    const once = await dialog("Copy this token now");
    expect(once.getByText(SECRET)).toBeDefined();
    expect(readsAfterIssue).toBe(0);

    // Closing re-reads; that read fails, and the page says so, with the secret gone.
    fireEvent.click(once.getByRole("button", { name: "I've saved it" }));
    expect(await screen.findByText(/couldn't say who you are/)).toBeDefined();
    expect(readsAfterIssue).toBeGreaterThan(0);
    expectGone();
  });
});
