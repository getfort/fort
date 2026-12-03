import { lifetime } from "./support/session_fortd.js";
// Demo mode's Access flows (decision M22i 1a 2a) through `demoTransport`: the `?demo-user=admin`
// admin issues, revokes, binds, unbinds, disables and enables; the last admin can't be removed;
// Sara holds no identity permission. Issued demo tokens are obviously fake.
import { Code, ConnectError, createClient } from "@connectrpc/connect";
import { fireEvent, render, screen } from "@testing-library/react";
import { createElement } from "react";
import { createMemoryRouter } from "react-router";
import { afterEach, describe, expect, it } from "vitest";

import { demoSeed } from "../src/demo/seed.js";
import { demoTransport } from "../src/demo/services.js";
import { ErrorDetailSchema } from "../src/gen/fort/v1/common_pb.js";
import { IdentityService } from "../src/gen/fort/v1/identity_service_pb.js";
import { App } from "../src/shell/App.js";

const IDENTITY = ["identities:read", "identities:manage", "roles:manage"];

function client(user?: "admin") {
  window.history.replaceState(null, "", user ? "/access?demo-user=admin" : "/access");
  return createClient(IdentityService, demoTransport(demoSeed(new Date())));
}

/** The refusal's ErrorDetail reason, or the gRPC code when there is none. */
async function refused(call: Promise<unknown>): Promise<{ code: Code; reason: string }> {
  try {
    await call;
  } catch (e) {
    const ce = ConnectError.from(e);
    return { code: ce.code, reason: ce.findDetails(ErrorDetailSchema)[0]?.reason ?? "" };
  }
  throw new Error("the call was not refused");
}

afterEach(() => {
  window.history.replaceState(null, "", "/");
});

describe("access_demo", () => {
  it("gives the admin the Access permissions and Sara none", async () => {
    const admin = (await client("admin").whoAmI({})).effectivePermissions;
    for (const p of IDENTITY) expect(admin).toContainEqual(expect.objectContaining({ permission: p, scope: "global" }));
    const sara = client();
    const mine = (await sara.whoAmI({})).effectivePermissions.map((e) => e.permission);
    expect(mine.filter((p) => IDENTITY.includes(p))).toEqual([]);
    expect((await refused(sara.listPrincipals({}))).code).toBe(Code.PermissionDenied);
  });

  it("issues an obviously fake token once and keeps only its prefix; revokes it", async () => {
    const api = client("admin");
    const res = await api.issueToken({ serviceAccountId: "sa_ci-deployer", description: "video", ttl: { seconds: 86_400n } });
    expect(res.token).toMatch(/^fort_demo_[a-z]{32}$/);
    expect(res.token).not.toContain("arc_pat_");
    expect(res.info?.prefix).toBe(res.token.slice(0, 16));
    const listed = (await api.listTokens({ principalId: "sa_ci-deployer" })).tokens;
    expect(listed.map((t) => t.prefix)).toContain(res.info?.prefix);
    expect(JSON.stringify(listed, (_k, v: unknown) => (typeof v === "bigint" ? v.toString() : v))).not.toContain(res.token);
    const revoked = await api.revokeToken({ tokenId: res.info?.id ?? "" });
    expect(revoked.info?.revokedTime).toBeDefined();
    expect((await refused(api.issueToken({ serviceAccountId: "sa_ci-deployer", ttl: { seconds: 60n } }))).code).toBe(Code.InvalidArgument);
  });

  it("binds and unbinds at project scope; refuses unbinding the last global admin", async () => {
    const api = client("admin");
    const { binding } = await api.bindRole({ binding: { role: "incident-responder", scope: "project:prj_support", subject: { kind: { case: "userId", value: "usr_lina" } } } });
    expect(binding?.scope).toBe("project:prj_support");
    expect((await api.listRoleBindings({})).bindings.map((b) => b.id)).toContain(binding?.id);
    await api.unbindRole({ bindingId: binding?.id ?? "" });
    expect((await api.listRoleBindings({})).bindings.map((b) => b.id)).not.toContain(binding?.id);
    expect((await api.listRoleBindings({})).bindings.find((b) => b.id === "rb_8")?.stale).toBe(true);
    expect(await refused(api.unbindRole({ bindingId: "rb_9" }))).toEqual({ code: Code.FailedPrecondition, reason: "last_admin" });
    expect((await refused(api.disablePrincipal({ principalId: "usr_dev" }))).reason).toBe("last_admin");
    await api.putRole({ role: { name: "identity-reader", permissions: ["identities:read"] } });
    const subject = { kind: { case: "userId" as const, value: "usr_lina" } };
    expect((await refused(api.bindRole({ binding: { role: "identity-reader", scope: "project:prj_support", subject } }))).reason).toBe("role_grants_nothing_at_project_scope");
  });

  it("disables and enables a principal", async () => {
    const api = client("admin");
    expect((await api.disablePrincipal({ principalId: "usr_omar" })).principal?.disabled).toBe(true);
    expect((await api.listPrincipals({})).principals.find((p) => p.id === "usr_omar")?.disabled).toBe(true);
    expect((await api.enablePrincipal({ principalId: "usr_omar" })).principal?.disabled).toBe(false);
  });

  it("as the admin, the page shows every tab with its controls; the last admin's removal is refused", { timeout: 20_000 }, async () => {
    window.history.replaceState(null, "", "/access?demo-user=admin");
    const seed = demoSeed(new Date());
    render(createElement(App, { transport: demoTransport(seed), session: seed.session, lifetime: lifetime(seed.session), routerFactory: (routes) => createMemoryRouter(routes, { initialEntries: ["/access?tab=bindings"] }) }));
    expect(await screen.findByRole("button", { name: "Grant a role…" })).toBeDefined();
    expect(await screen.findByText("sre-oncall")).toBeDefined();
    fireEvent.click((await screen.findAllByRole("button", { name: "Remove…" }))[0]!);
    fireEvent.click(await screen.findByRole("button", { name: "Remove binding" }));
    expect(await screen.findByText(/This would leave no global admin/)).toBeDefined();
  });
});
