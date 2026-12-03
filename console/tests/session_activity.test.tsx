import { A } from "./support/session_fortd.js";
// design/17 §3.2: the server moves the idle deadline on each API call that passes the guard,
// never on watch messages, and never past the session's maximum. The console keeps its banner
// in step and re-reads /auth/session before the warning first shows.
import { create, toBinary } from "@bufbuild/protobuf";
import { createClient } from "@connectrpc/connect";
import { render, screen } from "@testing-library/react";
import { createMemoryRouter } from "react-router";
import { describe, expect, it, vi } from "vitest";

import { AgentService, WatchAgentsResponseSchema } from "../src/gen/fort/v1/agent_service_pb.js";
import { HealthResponseSchema, SystemService } from "../src/gen/fort/v1/system_service_pb.js";
import { SessionController } from "../src/shell/sessionController.js";
import { SessionGate } from "../src/shell/SessionGate.js";
import { grpcWebResponse, guardResponse } from "./support/grpcweb.js";

const MIN = 60_000;
const T0 = Date.UTC(2026, 10, 4, 9, 0);

/** A fake fortd: `/auth/session` from `server`, gRPC from `api`. */
function fakeFortd() {
  const server = { idle: T0 + 30 * MIN, max: T0 + 12 * 60 * MIN, csrf: "c1", sessionReads: 0 };
  let api: () => Response = () =>
    grpcWebResponse(toBinary(HealthResponseSchema, create(HealthResponseSchema, { version: "0.1.0" })));
  const fetchFn: typeof fetch = (input) => {
    const url = input instanceof Request ? input.url : input.toString();
    if (url === "/auth/session") {
      server.sessionReads += 1;
      return Promise.resolve(
        new Response(
          JSON.stringify({
            session_generation: A,
            principal_display: "Sara Haddad",
            expires_at_ms: server.max,
            idle_expires_at_ms: server.idle,
            csrf_token: server.csrf,
            environment_name: "prod-eu-1",
          }),
          { status: 200 },
        ),
      );
    }
    return Promise.resolve(api());
  };
  return { server, fetchFn, setApi: (f: () => Response) => { api = f; } };
}

async function setup(initialIdle?: number) {
  const fortd = fakeFortd();
  if (initialIdle !== undefined) fortd.server.idle = initialIdle;
  const clock = { now: T0 };
  const controller = new SessionController({ fetchFn: fortd.fetchFn, now: () => clock.now, redirect: () => undefined });
  await controller.start();
  const system = createClient(SystemService, controller.getSnapshot().transport!);
  const agents = createClient(AgentService, controller.getSnapshot().transport!);
  const idle = () => controller.getSnapshot().session?.idleExpiresAtMs;
  return { fortd, clock, controller, system, agents, idle };
}

describe("session_activity", () => {
  it("moves the idle deadline on unary calls only, capped at the maximum", async () => {
    const { fortd, clock, controller, system, agents, idle } = await setup();
    await controller.start();
    expect(idle()).toBe(T0 + 30 * MIN);

    clock.now = T0 + 20 * MIN;
    await system.health({});
    expect(idle()).toBe(T0 + 50 * MIN);

    clock.now = T0 + 26 * MIN;
    await controller.tick();
    expect(fortd.server.sessionReads).toBe(1); // far from the deadline: no re-read
    expect(controller.getSnapshot().confirmedFor).toBeNull();

    // A watch delivering messages from t0+30 to t0+44 doesn't move the deadline.
    fortd.setApi(() =>
      grpcWebResponse(toBinary(WatchAgentsResponseSchema, create(WatchAgentsResponseSchema, { resumeToken: "r" }))),
    );
    for (const minute of [30, 37, 44]) {
      clock.now = T0 + minute * MIN;
      const seen = [];
      for await (const message of agents.watchAgents({})) seen.push(message);
      expect(seen).toHaveLength(1);
    }
    expect(idle()).toBe(T0 + 50 * MIN);

    // Near the deadline the session is re-read once, and the server's deadlines win.
    fortd.server.idle = T0 + 49 * MIN;
    clock.now = T0 + 45 * MIN;
    await controller.tick();
    await controller.tick();
    expect(fortd.server.sessionReads).toBe(2);
    expect(idle()).toBe(T0 + 49 * MIN);
    expect(controller.getSnapshot().confirmedFor).toBe(T0 + 49 * MIN);
  });

  it("invalidates before redirect and never counts a guard 401 as activity", async () => {
    const { clock, controller, system, fortd } = await setup();
    const life = controller.getSnapshot().lifetime!;
    clock.now = T0 + 20 * MIN;
    fortd.setApi(() => guardResponse(401));
    await expect(system.health({})).rejects.toThrow();
    expect(life.signal.aborted).toBe(true);
    expect(controller.getSnapshot().session).toBeNull();
    expect(controller.getSnapshot().load).toBe("signed_out");
    const reads = fortd.server.sessionReads;
    await controller.recheck();
    expect(fortd.server.sessionReads).toBe(reads);
  });

  it("never extends past the session's maximum", async () => {
    const { clock, controller, system, idle, fortd } = await setup();
    await controller.start();
    clock.now = fortd.server.max - 10 * MIN;
    await system.health({});
    expect(idle()).toBe(fortd.server.max);
  });

  it("shares one /auth/session read between parallel CSRF reloads", async () => {
    const { fortd, controller, system } = await setup();
    await controller.start();
    fortd.server.csrf = "c2";
    let refused = 0;
    fortd.setApi(() => {
      refused += 1;
      return refused <= 2
        ? guardResponse(403)
        : grpcWebResponse(toBinary(HealthResponseSchema, create(HealthResponseSchema, {})));
    });
    await Promise.all([system.health({}), system.health({})]);
    expect(fortd.server.sessionReads).toBe(2); // start + one shared reload
  });

  it("retries each request refused with an old token, even when another refreshed it first", async () => {
    const fortd = fakeFortd();
    const ok = () => grpcWebResponse(toBinary(HealthResponseSchema, create(HealthResponseSchema, {})));
    // Calls carrying c2 succeed; calls carrying c1 are refused (403) when the test releases them.
    const sent: string[] = [];
    const releases: (() => void)[] = [];
    const staggered: typeof fetch = (input, init) => {
      const url = input instanceof Request ? input.url : input.toString();
      if (url === "/auth/session") return fortd.fetchFn(input, init);
      const token = new Headers(init?.headers).get("x-fort-csrf") ?? "";
      sent.push(token);
      if (token === "c2") return Promise.resolve(ok());
      return new Promise((resolve) => {
        releases.push(() => { resolve(guardResponse(403)); });
      });
    };
    const controller = new SessionController({ fetchFn: staggered, now: () => T0, redirect: () => undefined });
    await controller.start(); // session token c1
    fortd.server.csrf = "c2"; // the server rotates it
    const client = createClient(SystemService, controller.getSnapshot().transport!);
    const first = client.health({});
    const second = client.health({});
    await vi.waitFor(() => { expect(releases).toHaveLength(2); });
    // The first 403 is reloaded and retried before the second 403 arrives.
    releases[0]?.();
    await first;
    releases[1]?.();
    await second;
    expect(sent).toEqual(["c1", "c1", "c2", "c2"]);
    expect(controller.getSnapshot().changed).toBe(false);
  });

  it("backs off after a failed re-read instead of retrying every second", async () => {
    const fortd = fakeFortd();
    let down = false;
    const fetchFn: typeof fetch = (input, init) => {
      const url = input instanceof Request ? input.url : input.toString();
      if (down && url === "/auth/session") {
        fortd.server.sessionReads += 1;
        return Promise.resolve(new Response("", { status: 502 }));
      }
      return fortd.fetchFn(input, init);
    };
    const clock = { now: T0 };
    const controller = new SessionController({ fetchFn, now: () => clock.now, redirect: () => undefined });
    await controller.start();
    down = true;
    clock.now = T0 + 26 * MIN; // inside the warning band
    await controller.tick();
    expect(fortd.server.sessionReads).toBe(2);
    clock.now += 1_000;
    await controller.tick();
    expect(fortd.server.sessionReads).toBe(2); // no retry a second later
    clock.now += 30_000;
    await controller.tick();
    expect(fortd.server.sessionReads).toBe(3);
    expect(controller.getSnapshot().confirmedFor).toBeNull();
  });

  it("re-learns the idle window from later reads", async () => {
    const { fortd, clock, controller, system, idle } = await setup(T0 + 5 * MIN);
    // The tab loads after 25 quiet minutes: only 5 minutes of the window are visible.
    fortd.server.idle = T0 + 5 * MIN;
    await controller.start();
    fortd.server.idle = T0 + 31 * MIN;
    clock.now = T0 + MIN;
    await controller.tick(); // near the deadline: re-read shows the full 30-minute window
    clock.now = T0 + 2 * MIN;
    await system.health({});
    expect(idle()).toBe(T0 + 32 * MIN);
  });

  it("shows the banner only after the server confirms the deadline", async () => {
    const fortd = fakeFortd();
    fortd.server.idle = Date.now() + 4 * MIN;
    fortd.server.max = Date.now() + 12 * 60 * MIN;
    render(
      <SessionGate
        fetchFn={fortd.fetchFn}
        redirect={() => undefined}
        routerFactory={(routes) => createMemoryRouter(routes, { initialEntries: ["/"] })}
      />,
    );
    expect(await screen.findByText(/Your session ends in 4 min/, {}, { timeout: 3000 })).toBeDefined();
    expect(fortd.server.sessionReads).toBe(2);
  });
});
