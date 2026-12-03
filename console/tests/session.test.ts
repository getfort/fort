// `GET /auth/session` (design/17 §2.2) and the sign-in URL; environment_name per owner Q1 (a).
import { describe, expect, it } from "vitest";

import { fetchSession, loginUrl, parseSession } from "../src/api/session.js";

const body = {
  session_generation: "11".repeat(32),
  principal_display: "Sara Haddad",
  expires_at_ms: 2_000_000,
  idle_expires_at_ms: 1_800_000,
  csrf_token: "tok",
  environment_name: "prod-eu-1",
};

const stub = (status: number, json: unknown): typeof fetch => () =>
  Promise.resolve(new Response(JSON.stringify(json), { status }));

describe("session", () => {
  it("parses the session", async () => {
    const result = await fetchSession(stub(200, body), "fort.example");
    expect(result).toEqual({
      kind: "ok",
      session: {
        sessionGeneration: "11".repeat(32),
        principalDisplay: "Sara Haddad",
        expiresAtMs: 2_000_000,
        idleExpiresAtMs: 1_800_000,
        csrfToken: "tok",
        environmentName: "prod-eu-1",
      },
    });
  });

  it("treats 401 as signed out and other failures as errors", async () => {
    expect(await fetchSession(stub(401, {}))).toEqual({ kind: "signed_out" });
    expect((await fetchSession(stub(500, {}))).kind).toBe("error");
    const throwing: typeof fetch = () => Promise.reject(new Error("offline"));
    expect((await fetchSession(throwing)).kind).toBe("error");
  });

  it("never defaults a missing field, except the environment name", () => {
    expect(parseSession({ ...body, csrf_token: undefined }, "h")).toBeUndefined();
    expect(parseSession({ ...body, csrf_token: "" }, "h")).toBeUndefined();
    expect(parseSession({ ...body, expires_at_ms: "soon" }, "h")).toBeUndefined();
    expect(parseSession([], "h")).toBeUndefined();
    expect(parseSession({ ...body, environment_name: undefined }, "fort.acme.internal")?.environmentName).toBe(
      "fort.acme.internal",
    );
  });

  it("builds a same-origin sign-in URL", () => {
    expect(loginUrl("/agents/billing/x?y=1")).toBe("/auth/login?return=%2Fagents%2Fbilling%2Fx%3Fy%3D1");
    expect(loginUrl("//evil.example/")).toBe("/auth/login?return=%2F");
    expect(loginUrl("https://evil.example/")).toBe("/auth/login?return=%2F");
  });
});
