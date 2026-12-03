import { create, toBinary } from "@bufbuild/protobuf";
import { createClient } from "@connectrpc/connect";
import { describe, expect, it, vi } from "vitest";

import { createSessionLifetime } from "../src/api/lifetime.js";
import { parseSession, parseSessionGeneration } from "../src/api/session.js";
import { AgentService } from "../src/gen/fort/v1/agent_service_pb.js";
import { SystemService, HealthResponseSchema } from "../src/gen/fort/v1/system_service_pb.js";
import { SessionController } from "../src/shell/sessionController.js";
import { grpcWebResponse } from "./support/grpcweb.js";
import { A, B, body, deferred, fakeSessionFortd, session } from "./support/session_fortd.js";

// contract: CON-008
describe("con_008_session_lifetime", () => {
  it("refuses malformed generations rather than deriving identity from other fields", () => {
    for (const value of [undefined, null, 1, "", A.toUpperCase().replace(/1/g, "A"), A + "0", A.slice(1), ` ${A}`, `${A}, ${A}`]) {
      expect(parseSession({ ...body(), session_generation: value }, "h")).toBeUndefined();
      expect(parseSessionGeneration(value)).toBeUndefined();
    }
    expect(parseSession(body(), "h")?.sessionGeneration).toBe(A);
    expect(() => { Reflect.apply(createSessionLifetime, undefined, ["bad"]); }).toThrow();
  });
  it("is terminal, idempotent, and never reopens an equal marker", () => {
    const life = createSessionLifetime(session().sessionGeneration);
    const effect = vi.fn();
    expect(life.runIfCurrent(effect)).toBe(true);
    life.invalidate("replacement");
    life.invalidate("dispose");
    expect(life.signal.aborted).toBe(true);
    expect(life.runIfCurrent(effect)).toBe(false);
    expect(effect).toHaveBeenCalledTimes(1);
    expect(() => { life.assertCurrent(); }).toThrow();
    expect(createSessionLifetime(session().sessionGeneration).isCurrent()).toBe(true);
  });
  it("keeps same-entry refresh stable, but new-entry same-principal discovery is terminal", async () => {
    const fort = fakeSessionFortd();
    const c = new SessionController({ fetchFn: fort.fetchFn, now: Date.now, redirect: vi.fn() });
    await c.start();
    const first = c.getSnapshot();
    await c.recheck();
    expect(c.getSnapshot().lifetime).toBe(first.lifetime);
    expect(c.getSnapshot().transport).toBe(first.transport);
    fort.server.current = session(B);
    await c.recheck();
    expect(first.lifetime?.signal.aborted).toBe(true);
    expect(c.getSnapshot().session).toBeNull();
    expect(c.getSnapshot().load).toBe("blocked");
    const reads = fort.server.reads;
    await c.recheck(); await c.start();
    expect(fort.server.reads).toBe(reads);
    c.dispose();
  });
  it("coalesces reads and cannot publish a late read after dispose, sign-out or invalid metadata", async () => {
    const pending = deferred<Response>();
    const fetchFn = vi.fn<typeof fetch>(() => pending.promise);
    const c = new SessionController({ fetchFn, now: Date.now, redirect: vi.fn() });
    const one = c.start(); const two = c.recheck();
    expect(fetchFn).toHaveBeenCalledTimes(1);
    c.dispose();
    pending.resolve(new Response(JSON.stringify(body())));
    await Promise.all([one, two]);
    expect(c.getSnapshot().session).toBeNull();
    for (const answer of [new Response("", { status: 401 }), new Response(JSON.stringify({ ...body(), session_generation: "bad" }))]) {
      const redirect = vi.fn();
      const next = new SessionController({ fetchFn: () => Promise.resolve(answer), now: Date.now, redirect });
      await next.start();
      expect(next.getSnapshot().session).toBeNull();
      expect(next.getSnapshot().load).not.toBe("ok");
      next.dispose();
    }
  });
  // contract: CON-003
  it("never retries a held old 403 action with a replacement's CSRF", async () => {
    const fort = fakeSessionFortd();
    const refusal = deferred<Response>();
    let attempts = 0;
    const fetchFn: typeof fetch = (input, init) => {
      if ((input instanceof Request ? input.url : String(input)).endsWith("/auth/session")) return fort.fetchFn(input, init);
      attempts += 1;
      return attempts === 1 ? refusal.promise : fort.fetchFn(input, init);
    };
    const c = new SessionController({ fetchFn, now: Date.now, redirect: vi.fn() });
    await c.start();
    const transport = c.getSnapshot().transport!;
    const action = createClient(AgentService, transport).stopAll({ reason: "old action", requestId: "old-id" }).catch((e: unknown) => e);
    await vi.waitFor(() => { expect(attempts).toBe(1); });
    fort.server.current = session(B);
    refusal.resolve(new Response("", { status: 403 }));
    await action;
    expect(attempts).toBe(1);
    expect(fort.server.accepted).toBe(0);
    expect(c.getSnapshot().load).toBe("blocked");
    await expect(createClient(AgentService, transport).stopAll({ reason: "old action", requestId: "old-id" })).rejects.toThrow();
    expect(attempts).toBe(1);
    c.dispose();
  });
  it("rejects a successful RPC with missing or mismatched response identity before activity", async () => {
    for (const marker of [null, "", "bad", "A".repeat(64), A.slice(1), A + "0", `${A}, ${A}`, B]) {
      const fort = fakeSessionFortd();
      const response = grpcWebResponse(toBinary(HealthResponseSchema, create(HealthResponseSchema, {})), undefined, marker);
      const cancel = vi.spyOn(response.body!, "cancel");
      const fetchFn: typeof fetch = (input, init) => (input instanceof Request ? input.url : String(input)).endsWith("/auth/session") ? fort.fetchFn(input, init) : Promise.resolve(response);
      const c = new SessionController({ fetchFn, now: Date.now, redirect: vi.fn() });
      await c.start();
      await expect(createClient(SystemService, c.getSnapshot().transport!).health({})).rejects.toThrow();
      expect(c.getSnapshot().session).toBeNull();
      expect(cancel).toHaveBeenCalledTimes(1);
      c.dispose();
    }
  });
});
