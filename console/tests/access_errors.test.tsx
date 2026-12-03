// Identity refusals in plain words (RBAC-007, RBAC-008; design/05 §2.12), and a double click on
// a write sends one call: identity writes carry no request_id.
import { Code } from "@connectrpc/connect";
import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { toFortError } from "../src/api/errors.js";
import { ErrorCode } from "../src/gen/fort/v1/common_pb.js";
import type { BindRoleRequest } from "../src/gen/fort/v1/identity_service_pb.js";
import { errorText } from "../src/pages/access/errorText.js";
import { accessFort, dialog, openTab, refusal, renderAt } from "./support/access_fort.js";

describe("access_errors_and_double_submit", () => {
  it("words last_admin, escalation and the project-scope refusals", () => {
    const text = (reason: string, code = ErrorCode.INVALID_REQUEST) => errorText(toFortError(refusal(Code.FailedPrecondition, { code, reason, message: "raw" })));
    expect(text("last_admin")).toMatch(/^This would leave no global admin \(RBAC-007\)/);
    expect(text("", ErrorCode.LAST_ADMIN)).toMatch(/^This would leave no global admin/);
    expect(text("escalation")).toBe("You can't grant more than you hold (RBAC-008).");
    expect(text("role_grants_nothing_at_project_scope")).toMatch(/grants nothing in one project/);
    expect(text("reserved_scope")).toMatch(/reserved/);
    expect(errorText(toFortError(refusal(Code.InvalidArgument, { code: ErrorCode.INVALID_REQUEST, message: "Invalid.", fieldViolations: [{ field: "ttl", description: "too long" }] })))).toBe("Invalid. ttl: too long");
    expect(text("other")).toBe("raw");
  });

  it("shows the last-admin refusal when removing the last admin binding", { timeout: 20_000 }, async () => {
    renderAt("/access?tab=bindings", accessFort({ identity: { unbindRole: () => { throw refusal(Code.FailedPrecondition, { code: ErrorCode.LAST_ADMIN, reason: "last_admin" }); } } }));
    fireEvent.click(await screen.findByRole("button", { name: "Remove…" }));
    const confirm = await dialog("Remove admin from Ada Stone");
    fireEvent.click(confirm.getByRole("button", { name: "Remove binding" }));
    expect(await confirm.findByText(/This would leave no global admin \(RBAC-007\)/)).toBeDefined();
  });

  it("shows the escalation refusal from the bind form", { timeout: 20_000 }, async () => {
    const sent: BindRoleRequest[] = [];
    renderAt("/access?tab=bindings", accessFort({
      identity: {
        bindRole: (req) => {
          sent.push(req);
          throw refusal(Code.PermissionDenied, { code: ErrorCode.ROLE_ESCALATION, reason: "escalation" });
        },
      },
    }));
    fireEvent.click(await screen.findByRole("button", { name: "Grant a role…" }));
    const form = await dialog("Grant a role");
    await form.findByRole("option", { name: "triage" });
    fireEvent.change(form.getByRole("combobox", { name: "Role" }), { target: { value: "triage" } });
    fireEvent.change(form.getByRole("combobox", { name: "Project" }), { target: { value: "prj_ops" } });
    await form.findByRole("option", { name: /^Ben Ito/ });
    fireEvent.change(form.getByRole("combobox", { name: "User" }), { target: { value: "usr_ben" } });
    fireEvent.click(form.getByRole("button", { name: "Grant role" }));
    expect(await form.findByText("You can't grant more than you hold (RBAC-008).")).toBeDefined();
    expect(sent[0]?.binding?.scope).toBe("project:prj_ops");
  });

  it("sends one UnbindRole for a double click on Remove binding", { timeout: 20_000 }, async () => {
    let calls = 0;
    let release: () => void = () => undefined;
    renderAt("/access", accessFort({
      identity: {
        unbindRole: async () => {
          calls += 1;
          await new Promise<void>((resolve) => { release = resolve; });
          return {};
        },
      },
    }));
    await openTab("Bindings");
    fireEvent.click(await screen.findByRole("button", { name: "Remove…" }));
    const confirm = await dialog("Remove admin from Ada Stone");
    const button = confirm.getByRole("button", { name: "Remove binding" });
    act(() => {
      fireEvent.click(button);
      fireEvent.click(button);
    });
    await waitFor(() => { expect(calls).toBe(1); });
    expect(confirm.getByRole("button", { name: "Working…" })).toHaveProperty("disabled", true);
    act(() => { release(); });
    await waitFor(() => { expect(screen.queryByRole("dialog")).toBeNull(); });
    expect(calls).toBe(1);
  });
});
