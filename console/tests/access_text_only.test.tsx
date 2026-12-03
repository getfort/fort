// contract: CON-010
// Markup-like API strings stay text on every Access tab and dialog (design/17 §3.8, C-18): names,
// subjects, descriptions, scopes, token text and server error messages create no element, no
// href and no title.
import { Code } from "@connectrpc/connect";
import { fireEvent, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { ErrorCode, PrincipalKind } from "../src/gen/fort/v1/common_pb.js";
import { expectLiteral, PAYLOADS } from "./support/payloads.js";
import { accessFort, dialog, expandAccount, openTab, refusal, renderAt } from "./support/access_fort.js";

const HOSTILE = [...PAYLOADS, '<a href="javascript:alert(1)">x</a>', "javascript:alert(1)"];

function transport(p: string) {
  return accessFort({
    principals: [
      { id: "usr_x", kind: PrincipalKind.USER, display: `user ${p}`, oidcIssuer: `issuer ${p}`, oidcSubject: `sub ${p}` },
      { id: "sa_x", kind: PrincipalKind.SERVICE_ACCOUNT, name: "robot", display: `robot ${p}` },
    ],
    roles: [{ name: "custom-x", description: `role ${p}`, permissions: ["agents:read"] }],
    bindings: [
      { id: "rb_1", role: "custom-x", scope: "project:prj_x", createdBy: `actor ${p}`, subject: { kind: { case: "group", value: { issuerName: `gi ${p}`, name: `group ${p}` } } } },
      { id: "rb_2", role: "custom-x", scope: `project:${p}`, subject: { kind: { case: "oidc", value: { issuerName: "corp", subject: `oidc ${p}` } } } },
    ],
    projects: [{ id: "prj_x", name: `project ${p}` }],
    tokens: [{ id: "tok_1", principalId: "sa_x", prefix: `prefix ${p}`, description: `token ${p}` }],
    identity: {
      disablePrincipal: () => { throw refusal(Code.FailedPrecondition, { code: ErrorCode.INVALID_REQUEST, message: `error ${p}` }); },
      issueToken: () => ({ info: { id: "tok_2", principalId: "sa_x", prefix: "fort_demo_aaaaaa" }, token: `secret ${p}` }),
    },
  });
}

/** CON-010 over everything on the page now. */
function expectTextOnly(p: string) {
  expectLiteral(document.body, p);
  expect(document.querySelectorAll("[title]")).toHaveLength(0);
  for (const a of Array.from(document.querySelectorAll("a"))) {
    const href = a.getAttribute("href") ?? "";
    expect(href.startsWith("/")).toBe(true);
    expect(href.toLowerCase()).not.toContain("javascript");
    expect(href).not.toContain(p);
  }
}

describe("con_010_access_text_only", () => {
  for (const p of HOSTILE) {
    it(`keeps ${JSON.stringify(p)} as text on every tab and dialog`, { timeout: 30_000 }, async () => {
      renderAt("/access", transport(p));
      expect(await screen.findByText(`user ${p}`)).toBeDefined();
      expect(screen.getByText(`sub ${p}`)).toBeDefined();
      expectTextOnly(p);

      // A refusal's message, inside a confirmation naming the principal.
      fireEvent.click(screen.getAllByRole("button", { name: "Disable…" })[0]!);
      const confirm = await dialog(`Disable user ${p}`);
      fireEvent.click(confirm.getByRole("button", { name: "Disable" }));
      expect(await confirm.findByText(`error ${p}`)).toBeDefined();
      expectTextOnly(p);
      fireEvent.click(confirm.getByRole("button", { name: "Cancel" }));

      await openTab("Roles");
      expect(await screen.findByText(`role ${p}`)).toBeDefined();
      expectTextOnly(p);

      await openTab("Bindings");
      expect(await screen.findByText(`group ${p}`)).toBeDefined();
      expect(await screen.findByText(`project ${p}`)).toBeDefined();
      expect(screen.getByText(`oidc ${p}`)).toBeDefined();
      expect(screen.getByText(`by actor ${p}`)).toBeDefined();
      expectTextOnly(p);
      fireEvent.click(screen.getAllByRole("button", { name: "Remove…" })[0]!);
      await dialog(`Remove custom-x from group ${p}`);
      expectTextOnly(p);
      fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

      await openTab("Service accounts");
      await expandAccount("robot");
      expect(await screen.findByText(`token ${p}`)).toBeDefined();
      expect(screen.getByText(`prefix ${p}`)).toBeDefined();
      expectTextOnly(p);

      // The issued token itself is API text too.
      fireEvent.click(screen.getByRole("button", { name: "Issue token…" }));
      fireEvent.click((await dialog("Issue a token")).getByRole("button", { name: "Issue token" }));
      const once = await dialog("Copy this token now");
      expect(once.getByText(`secret ${p}`)).toBeDefined();
      expectTextOnly(p);
    });
  }
});
