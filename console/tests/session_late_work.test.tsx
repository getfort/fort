import { create, toBinary } from "@bufbuild/protobuf";
import { createClient } from "@connectrpc/connect";
import { describe, expect, it, vi } from "vitest";

import { bindLifetime } from "../src/api/transport.js";
import { fakeTransport } from "../src/api/fake.js";
import { AgentService } from "../src/gen/fort/v1/agent_service_pb.js";
import { HealthResponseSchema, SystemService } from "../src/gen/fort/v1/system_service_pb.js";
import { SessionController } from "../src/shell/sessionController.js";
import { grpcWebResponse } from "./support/grpcweb.js";
import { B, body, deferred, fakeSessionFortd, lifetime, session } from "./support/session_fortd.js";

// contract: CON-008
describe("con_008_late_work", () => {
  it("fences an abort-ignoring unary result and every future send from the retained client", async () => {
    const held = deferred<{ version: string }>();
    const handler = vi.fn(() => held.promise);
    const life = lifetime();
    const transport = bindLifetime(fakeTransport((r) => r.service(SystemService, { health: handler })), life);
    const client = createClient(SystemService, transport);
    const answer = client.health({}).catch((e: unknown) => e);
    await vi.waitFor(() => { expect(handler).toHaveBeenCalledTimes(1); });
    life.invalidate("replacement");
    held.resolve({ version: "old-private-data" });
    expect(await answer).not.toHaveProperty("version");
    await expect(client.health({})).rejects.toThrow();
    expect(handler).toHaveBeenCalledTimes(1);
  });
  it("cannot yield old watch messages or reconnect after invalidation", async () => {
    const held = deferred<undefined>();
    const entered = deferred<undefined>();
    const life = lifetime();
    const transport = bindLifetime(fakeTransport((r) => r.service(AgentService, {
      async *watchAgents() {
        entered.resolve(undefined);
        await held.promise;
        yield { resumeToken: "old-resume", event: { case: "snapshotEnd", value: {} } };
      },
    })), life);
    const seen: string[] = [];
    const client = createClient(AgentService, transport);
    const read = (async () => { for await (const msg of client.watchAgents({})) seen.push(msg.resumeToken); })().catch(() => undefined);
    await entered.promise;
    life.invalidate("replacement");
    held.resolve(undefined);
    await read;
    expect(seen).toEqual([]);
    await expect(client.watchAgents({})[Symbol.asyncIterator]().next()).rejects.toThrow();
  });
  it("ignores a late 401, activity and session read after the old document disposes", async () => {
    const fort = fakeSessionFortd();
    const held = deferred<Response>();
    const redirect = vi.fn();
    let hold = false;
    let reached = 0;
    const fetchFn: typeof fetch = (input, init) => {
      if (hold) { reached += 1; return held.promise; }
      return fort.fetchFn(input, init);
    };
    const c = new SessionController({ fetchFn, now: Date.now, redirect });
    await c.start();
    hold = true;
    const request = createClient(SystemService, c.getSnapshot().transport!).health({}).catch(() => undefined);
    const recheck = c.recheck();
    await vi.waitFor(() => { expect(reached).toBe(2); });
    c.dispose();
    held.resolve(new Response("", { status: 401 }));
    await Promise.all([request, recheck]);
    expect(redirect).not.toHaveBeenCalled();
    expect(c.getSnapshot().session).toBeNull();
    const next = new SessionController({ fetchFn: () => Promise.resolve(new Response(JSON.stringify(body()))), now: Date.now, redirect });
    await next.start();
    expect(next.getSnapshot().session).not.toBeNull();
    next.dispose();
  });
  it("cannot publish held discovery JSON after response-metadata replacement invalidates its epoch", async () => {
    const fort = fakeSessionFortd();
    const json = deferred<unknown>();
    const response = new Response();
    const parsing = vi.spyOn(response, "json").mockReturnValue(json.promise);
    let holdRead = false;
    const fetchFn: typeof fetch = (input, init) => {
      if ((input instanceof Request ? input.url : String(input)).endsWith("/auth/session") && holdRead) return Promise.resolve(response);
      if (holdRead && !(input instanceof Request ? input.url : String(input)).endsWith("/auth/session")) return Promise.resolve(grpcWebResponse(toBinary(HealthResponseSchema, create(HealthResponseSchema, {})), undefined, B));
      return fort.fetchFn(input, init);
    };
    const redirect = vi.fn();
    const c = new SessionController({ fetchFn, now: Date.now, redirect });
    await c.start();
    const transport = c.getSnapshot().transport!;
    holdRead = true;
    const read = c.recheck();
    await vi.waitFor(() => { expect(parsing).toHaveBeenCalledTimes(1); });
    fort.server.current = session(B);
    // A different response generation must fence the consumer even during held discovery.
    const answer = await createClient(SystemService, transport).health({}).catch(() => undefined);
    expect(answer).toBeUndefined();
    expect(c.getSnapshot().load).toBe("blocked");
    json.resolve(body());
    await read;
    expect(c.getSnapshot().session).toBeNull();
    expect(redirect).not.toHaveBeenCalled();
    c.dispose();
  });

});
