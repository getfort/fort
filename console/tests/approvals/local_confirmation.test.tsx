// Local accounts in the SPA (M25d, design/18 §4/§6): the password confirmation link is only ever
// the console's own page for one challenge (CON-001, CON-010, APR-017), the dialog says what to
// do, the OIDC-only refusal carries operator guidance, and the user box offers "Change password"
// only to a local account.
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { PrincipalKind } from "../../src/gen/fort/v1/common_pb.js";
import { BeginDecisionResponseSchema } from "../../src/gen/fort/v1/approval_service_pb.js";
import { PrincipalSchema, WhoAmIResponseSchema } from "../../src/gen/fort/v1/identity_service_pb.js";
import { kindLabel, principalName } from "../../src/pages/access/format.js";
import { refusalGuidance } from "../../src/pages/approvals/guidance.js";
import { StepUpDialog } from "../../src/pages/approvals/StepUpDialog.js";
import { isLocalConfirmationPath, pickVerification } from "../../src/pages/approvals/stepup.js";
import { UserBox } from "../../src/shell/UserBox.js";
import { approval } from "./support.js";

const ID = "01JCK7Q3ABCDEFGHJKMNPQRSTV";
const PATH = `/auth/local/confirm/${ID}`;
const begun = (uri: string, shown = approval()) =>
  create(BeginDecisionResponseSchema, {
    challengeId: "chl_1",
    localConfirmationUri: uri,
    expiresTime: timestampFromMs(Date.now() + 9 * 60_000),
    approval: shown,
    bindingSummary: "APPROVE once: sre-agent → ops/restart_deployment, hash 16c815b1209ea100",
  });

describe("local confirmation address", () => {
  it("accepts exactly the console's own page for one challenge", () => {
    expect(isLocalConfirmationPath(PATH)).toBe(true);
    for (const bad of [
      "",
      `https://evil.example${PATH}`,
      `//evil.example${PATH}`,
      `${PATH}/`,
      `${PATH}?x=1`,
      `${PATH}#x`,
      "/auth/local/confirm/short",
      `/auth/local/confirm/${ID.toLowerCase()}`,
      `/auth/local/confirm/${ID}\n`,
      `/x${PATH}`,
      "javascript:alert(1)",
    ]) expect(isLocalConfirmationPath(bad), bad).toBe(false);
  });

  it("opens the path as a local, complete verification and nothing else", () => {
    expect(pickVerification(begun(PATH))).toEqual({ url: PATH, openable: true, complete: true, local: true });
    expect(pickVerification(begun("https://evil.example/x")).openable).toBe(false);
  });
});

describe("the dialog", () => {
  const phase = (uri: string) => ({ kind: "waiting" as const, begin: begun(uri), lostContact: false });
  const props = { approval: approval(), onCancel: vi.fn(), onReopen: vi.fn(), onClose: vi.fn() };

  it("links to the confirmation page without an opener and takes no password", () => {
    const { container } = render(<StepUpDialog {...props} phase={phase(PATH)} />);
    const link = screen.getByRole("link", { name: "Confirm with your password" });
    expect(link.getAttribute("href")).toBe(PATH);
    expect(link.getAttribute("rel")).toBe("noopener noreferrer");
    expect(link.getAttribute("target")).toBe("_blank");
    expect(container.ownerDocument.querySelector("input[type=password]")).toBeNull();
    expect(screen.getByText(/Waiting for your password confirmation/)).toBeTruthy();
  });

  it("shows no link for an address that is not the confirmation page", () => {
    render(<StepUpDialog {...props} phase={phase("https://evil.example/x")} />);
    expect(screen.queryByRole("link", { name: "Confirm with your password" })).toBeNull();
    expect(screen.getByText(/isn't the console's confirmation page/)).toBeTruthy();
  });
});

describe("guidance", () => {
  it("explains the OIDC-only refusal and only that", () => {
    expect(refusalGuidance("oidc_required")).toMatch(/identity provider/);
    expect(refusalGuidance("something_else")).toBeUndefined();
  });
});

describe("the user box", () => {
  const who = (kind: PrincipalKind) =>
    create(WhoAmIResponseSchema, { principal: create(PrincipalSchema, { id: "p1", kind, display: "Pat", name: "pat" }) });

  it("offers Change password only to a local account", () => {
    const local = render(<UserBox who={who(PrincipalKind.LOCAL_USER)} fallbackName="Pat" csrfToken="c" />);
    const link = screen.getByRole("link", { name: "Change password" });
    expect(link.getAttribute("href")).toBe("/auth/local/password");
    local.unmount();
    render(<UserBox who={who(PrincipalKind.USER)} fallbackName="Pat" csrfToken="c" />);
    expect(screen.queryByRole("link", { name: "Change password" })).toBeNull();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy();
  });
});

describe("access pages", () => {
  it("name a local account by its username", () => {
    const p = create(PrincipalSchema, { id: "p1", kind: PrincipalKind.LOCAL_USER, localUsername: "pat-lee" });
    expect(kindLabel(p.kind)).toBe("Local user");
    expect(principalName(p)).toBe("pat-lee");
  });
});

describe("con_010_local_confirmation_safe_render", () => {
  // contract: CON-010, APR-017
  it("renders hostile text as text only", () => {
    const hostile = '<img src=x onerror="alert(1)"><script>alert(2)</script>';
    // The dialog shows `begin.approval` (the one `BeginDecision` returned) ahead of the prop, so
    // the hostile arguments go there; the prop is benign, as a control.
    const shown = approval({ argumentsJson: hostile });
    const phase = { kind: "waiting" as const, begin: begun(PATH, shown), lostContact: false };
    const props = { approval: approval(), onCancel: vi.fn(), onReopen: vi.fn(), onClose: vi.fn() };
    const { container } = render(<StepUpDialog {...props} phase={phase} />);
    // The payload is on the page as its literal text...
    const page = container.ownerDocument.body.textContent;
    expect(page).toContain('<img src=x onerror="alert(1)">');
    expect(page).toContain("<script>alert(2)</script>");
    // ...and no element was made from it.
    expect(container.ownerDocument.querySelector("img")).toBeNull();
    expect(container.ownerDocument.querySelector("script")).toBeNull();
    expect(container.ownerDocument.querySelector("[onerror]")).toBeNull();
    const who = create(WhoAmIResponseSchema, {
      principal: create(PrincipalSchema, { id: "p1", kind: PrincipalKind.LOCAL_USER, display: hostile, name: "pat" }),
    });
    const box = render(<UserBox who={who} fallbackName="Pat" />);
    expect(box.container.querySelector("img")).toBeNull();
    expect(box.container.textContent).toContain("<img src=x");
  });
});
