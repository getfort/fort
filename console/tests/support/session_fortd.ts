import { create, toBinary } from "@bufbuild/protobuf";
import { afterEach } from "vitest";

import { createSessionLifetime } from "../../src/api/lifetime.js";
import { parseSessionGeneration, type Session } from "../../src/api/session.js";
import { HealthResponseSchema } from "../../src/gen/fort/v1/system_service_pb.js";
import { grpcWebResponse } from "./grpcweb.js";

export const A = "11".repeat(32);
export const B = "22".repeat(32);
export function session(generation = A): Session {
  const parsed = parseSessionGeneration(generation);
  if (parsed === undefined) throw new Error("Invalid test generation");
  return { sessionGeneration: parsed, principalDisplay: "Equal Name", csrfToken: `csrf-${generation}`, environmentName: "test", expiresAtMs: Date.now() + 43_200_000, idleExpiresAtMs: Date.now() + 1_800_000 };
}
const lives: ReturnType<typeof createSessionLifetime>[] = [];
export function lifetime(s = session()) {
  const life = createSessionLifetime(s.sessionGeneration);
  lives.push(life);
  return life;
}
afterEach(() => { for (const life of lives.splice(0)) life.invalidate("dispose"); });
export function body(s = session()) {
  return { session_generation: s.sessionGeneration, principal_display: s.principalDisplay, csrf_token: s.csrfToken, environment_name: s.environmentName, expires_at_ms: s.expiresAtMs, idle_expires_at_ms: s.idleExpiresAtMs };
}
export function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
export function fakeSessionFortd() {
  const server = { current: session(), reads: 0, accepted: 0, attempted: 0, ended: false };
  const fetchFn: typeof fetch = (input, init) => {
    const url = (input instanceof Request ? input.url : String(input));
    if (url.endsWith("/auth/session")) {
      server.reads += 1;
      return Promise.resolve(new Response(JSON.stringify(body(server.current)), { status: server.ended ? 401 : 200 }));
    }
    server.attempted += 1;
    if (new Headers(init?.headers).get("x-fort-csrf") !== server.current.csrfToken) return Promise.resolve(new Response("", { status: 403 }));
    server.accepted += 1;
    return Promise.resolve(grpcWebResponse(toBinary(HealthResponseSchema, create(HealthResponseSchema, { version: server.current.sessionGeneration })), undefined, server.current.sessionGeneration));
  };
  return { server, fetchFn };
}
