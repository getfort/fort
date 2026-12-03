// The Access forms (design/05 §2.4, §2.12): role name rules, TTL bounds (1 h to 365 d), the
// binding scope in wire form, and reading every page of a list.
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { PrincipalKind } from "../src/gen/fort/v1/common_pb.js";
import type { BindRoleRequest, IssueTokenRequest, ListPrincipalsRequest, PutRoleRequest } from "../src/gen/fort/v1/identity_service_pb.js";
import { ttlSeconds } from "../src/pages/access/IssueToken.js";
import { listAll } from "../src/pages/access/paged.js";
import { roleNameProblem } from "../src/pages/access/RoleEditor.js";
import { accessFort, dialog, expandAccount, renderAt } from "./support/access_fort.js";

describe("access_forms", () => {
  it("checks role names as design/05 §2.12 does", () => {
    expect(roleNameProblem("incident-responder", [])).toBeUndefined();
    expect(roleNameProblem("a", [])).toMatch(/2–63 characters/);
    expect(roleNameProblem("Ops", [])).toMatch(/lowercase/);
    expect(roleNameProblem("9ops", [])).toMatch(/starting with a letter/);
    expect(roleNameProblem(`a${"b".repeat(63)}`, [])).toMatch(/2–63/);
    expect(roleNameProblem("operator", [])).toBe("That is a built-in role.");
    expect(roleNameProblem("builtin-x", [])).toMatch(/reserved/);
    expect(roleNameProblem("arc-x", [])).toMatch(/reserved/);
    expect(roleNameProblem("triage", ["triage"])).toMatch(/exists/);
  });

  it("bounds the TTL to 1 hour … 365 days", () => {
    expect(ttlSeconds("90d", "")).toEqual({ seconds: 90 * 86_400 });
    expect(ttlSeconds("custom", "1")).toEqual({ seconds: 3_600 });
    expect(ttlSeconds("custom", "8760")).toEqual({ seconds: 365 * 86_400 });
    expect(ttlSeconds("custom", "0")).toHaveProperty("problem");
    expect(ttlSeconds("custom", "8761")).toHaveProperty("problem");
    expect(ttlSeconds("custom", "1.5")).toHaveProperty("problem");
    expect(ttlSeconds("custom", "")).toHaveProperty("problem");
  });

  it("issues with the default 90 days, refuses a custom TTL out of bounds", { timeout: 20_000 }, async () => {
    const sent: IssueTokenRequest[] = [];
    renderAt("/access?tab=accounts", accessFort({ identity: { issueToken: (req) => { sent.push(req); return { info: { prefix: "fort_demo_zzzzzz" }, token: "fort_demo_zzzzzzzz" }; } } }));
    await expandAccount("deployer");
    fireEvent.click(await screen.findByRole("button", { name: "Issue token…" }));
    const form = await dialog("Issue a token");
    expect(form.getByRole("button", { name: "90 days" })).toHaveProperty("ariaPressed", "true");
    fireEvent.click(form.getByRole("button", { name: "Custom" }));
    const issue = form.getByRole("button", { name: "Issue token" });
    expect(issue).toHaveProperty("disabled", true);
    fireEvent.change(form.getByRole("textbox", { name: /^Hours/ }), { target: { value: "9000" } });
    expect(form.getByText("At most 365 days (8760 hours).")).toBeDefined();
    expect(issue).toHaveProperty("disabled", true);
    fireEvent.click(form.getByRole("button", { name: "90 days" }));
    fireEvent.click(issue);
    await dialog("Copy this token now");
    expect(sent[0]?.ttl?.seconds).toBe(BigInt(90 * 86_400));
    expect(sent[0]?.serviceAccountId).toBe("sa_deployer");
  });

  it("creates a role with the picked permissions, refusing a bad name", { timeout: 20_000 }, async () => {
    const sent: PutRoleRequest[] = [];
    renderAt("/access?tab=roles", accessFort({ identity: { putRole: (req) => { sent.push(req); return { role: req.role }; } } }));
    fireEvent.click(await screen.findByRole("button", { name: "New role…" }));
    const form = await dialog("New role");
    fireEvent.change(form.getByRole("textbox", { name: /^Name/ }), { target: { value: "admin" } });
    expect(form.getByText("That is a built-in role.")).toBeDefined();
    fireEvent.change(form.getByRole("textbox", { name: /^Name/ }), { target: { value: "on-call" } });
    const create = form.getByRole("button", { name: "Create role" });
    expect(create).toHaveProperty("disabled", true);
    fireEvent.click(form.getByRole("checkbox", { name: "agents:stop" }));
    fireEvent.click(form.getByRole("checkbox", { name: "agents:read" }));
    fireEvent.click(create);
    await waitFor(() => { expect(screen.queryByRole("dialog")).toBeNull(); });
    expect(sent[0]?.role).toMatchObject({ name: "on-call", permissions: ["agents:read", "agents:stop"] });
  });

  it("binds globally as scope global", { timeout: 20_000 }, async () => {
    const sent: BindRoleRequest[] = [];
    renderAt("/access?tab=bindings", accessFort({ identity: { bindRole: (req) => { sent.push(req); return { binding: req.binding }; } } }));
    fireEvent.click(await screen.findByRole("button", { name: "Grant a role…" }));
    const form = await dialog("Grant a role");
    await form.findByRole("option", { name: "triage" });
    fireEvent.change(form.getByRole("combobox", { name: "Role" }), { target: { value: "triage" } });
    fireEvent.click(form.getByRole("button", { name: "Everywhere" }));
    fireEvent.click(form.getByRole("button", { name: "Group" }));
    fireEvent.change(form.getByRole("textbox", { name: /^Issuer name/ }), { target: { value: "corp" } });
    fireEvent.change(form.getByRole("textbox", { name: /^Group name/ }), { target: { value: "sre" } });
    fireEvent.click(form.getByRole("button", { name: "Grant role" }));
    await waitFor(() => { expect(sent).toHaveLength(1); });
    expect(sent[0]?.binding?.scope).toBe("global");
    expect(sent[0]?.binding?.subject?.kind).toEqual({ case: "group", value: expect.objectContaining({ issuerName: "corp", name: "sre" }) as unknown });
  });

  it.each([
    ["Group", /^Group name/, " ops ", "group"],
    ["OIDC subject", /^Subject/, "user 42 ", "oidc"],
  ])("sends a %s exactly as typed, spaces included", { timeout: 20_000 }, async (button, field, typed, kase) => {
    const sent: BindRoleRequest[] = [];
    renderAt("/access?tab=bindings", accessFort({ identity: { bindRole: (req) => { sent.push(req); return { binding: req.binding }; } } }));
    fireEvent.click(await screen.findByRole("button", { name: "Grant a role…" }));
    const form = await dialog("Grant a role");
    await form.findByRole("option", { name: "triage" });
    fireEvent.change(form.getByRole("combobox", { name: "Role" }), { target: { value: "triage" } });
    fireEvent.click(form.getByRole("button", { name: "Everywhere" }));
    fireEvent.click(form.getByRole("button", { name: button }));
    fireEvent.change(form.getByRole("textbox", { name: /^Issuer name/ }), { target: { value: "corp" } });
    fireEvent.change(form.getByRole("textbox", { name: field }), { target: { value: typed } });
    fireEvent.click(form.getByRole("button", { name: "Grant role" }));
    await waitFor(() => { expect(sent).toHaveLength(1); });
    const value = kase === "group" ? { issuerName: "corp", name: typed } : { issuerName: "corp", subject: typed };
    expect(sent[0]?.binding?.subject?.kind).toEqual({ case: kase, value: expect.objectContaining(value) as unknown });
  });

  it("binds to a typed project id when the projects can't be listed (no projects:read)", { timeout: 20_000 }, async () => {
    const sent: BindRoleRequest[] = [];
    renderAt("/access?tab=bindings", accessFort({
      permissions: ["identities:read", "roles:manage"],
      projectsDenied: true,
      identity: { bindRole: (req) => { sent.push(req); return { binding: req.binding }; } },
    }));
    fireEvent.click(await screen.findByRole("button", { name: "Grant a role…" }));
    const form = await dialog("Grant a role");
    await form.findByRole("option", { name: "triage" });
    fireEvent.change(form.getByRole("combobox", { name: "Role" }), { target: { value: "triage" } });
    expect(await form.findByText(/couldn't list the projects/)).toBeDefined();
    expect(form.queryByRole("combobox", { name: "Project" })).toBeNull();
    fireEvent.change(form.getByRole("textbox", { name: /^Project id/ }), { target: { value: " prj_payments " } });
    fireEvent.change(form.getByRole("combobox", { name: "User" }), { target: { value: "usr_ben" } });
    fireEvent.click(form.getByRole("button", { name: "Grant role" }));
    await waitFor(() => { expect(sent).toHaveLength(1); });
    expect(sent[0]?.binding?.scope).toBe("project:prj_payments");
  });

  it.each([
    ["an empty, filtered project list", []],
    ["a project list without the target", [{ id: "prj_ops", name: "ops" }]],
  ])("binds to a typed project id given %s (ListProjects filters by projects:read, API-004)", { timeout: 20_000 }, async (_label, projects) => {
    const sent: BindRoleRequest[] = [];
    renderAt("/access?tab=bindings", accessFort({
      permissions: ["identities:read", "roles:manage", "agents:stop"],
      projects,
      identity: { bindRole: (req) => { sent.push(req); return { binding: req.binding }; } },
    }));
    fireEvent.click(await screen.findByRole("button", { name: "Grant a role…" }));
    const form = await dialog("Grant a role");
    await form.findByRole("option", { name: "triage" });
    fireEvent.change(form.getByRole("combobox", { name: "Role" }), { target: { value: "triage" } });
    if (projects.length > 0) {
      await form.findByRole("option", { name: "ops" });
      fireEvent.change(form.getByRole("combobox", { name: "Project" }), { target: { value: "typed:" } });
    }
    fireEvent.change(await form.findByRole("textbox", { name: /^Project id/ }), { target: { value: "prj_payments" } });
    fireEvent.change(form.getByRole("combobox", { name: "User" }), { target: { value: "usr_ben" } });
    fireEvent.click(form.getByRole("button", { name: "Grant role" }));
    await waitFor(() => { expect(sent).toHaveLength(1); });
    expect(sent[0]?.binding?.scope).toBe("project:prj_payments");
  });

  it("reads every page of principals", { timeout: 20_000 }, async () => {
    const asked: ListPrincipalsRequest[] = [];
    renderAt("/access", accessFort({
      identity: {
        listPrincipals: (req) => {
          asked.push(req);
          return req.pageToken === ""
            ? { principals: [{ id: "usr_1", kind: PrincipalKind.USER, display: "Page One" }], nextPageToken: "p2" }
            : { principals: [{ id: "usr_2", kind: PrincipalKind.USER, display: "Page Two" }], nextPageToken: "" };
        },
      },
    }));
    expect(await screen.findByText("Page Two")).toBeDefined();
    expect(screen.getByText("Page One")).toBeDefined();
    expect(asked.slice(0, 2).map((r) => [r.pageToken, r.pageSize])).toEqual([["", 500], ["p2", 500]]);
  });

  it("stops after 50 pages and says the list is incomplete", async () => {
    let pages = 0;
    const res = await listAll((token) => { pages += 1; return Promise.resolve({ items: [token], next: "more" }); });
    expect(pages).toBe(50);
    expect(res.complete).toBe(false);
  });
});
