import { lifetime, session } from "./support/session_fortd.js";
// The console transport (design/17 §2.2, §3.3, §4): CSRF header, same origin, binary gRPC-web,
// the guard's 401/403 answers, and errors mapped from ErrorDetail.
import { create, toBinary } from "@bufbuild/protobuf";
import { Code, ConnectError, createClient } from "@connectrpc/connect";
import { describe as group, expect, it, vi } from "vitest";

import { describe, toFortError } from "../src/api/errors.js";
import { createFortTransport, STREAMING_PATHS, type TransportHooks } from "../src/api/transport.js";
import { AgentService, WatchAgentsResponseSchema } from "../src/gen/fort/v1/agent_service_pb.js";
import { ErrorCode, ErrorDetailSchema } from "../src/gen/fort/v1/common_pb.js";
import { HealthResponseSchema, SystemService } from "../src/gen/fort/v1/system_service_pb.js";
import { grpcWebResponse, guardResponse } from "./support/grpcweb.js";

const ok = () =>
  grpcWebResponse(toBinary(HealthResponseSchema, create(HealthResponseSchema, { version: "0.1.0" })));

function setup(responses: Response[], reloadTo: string | null = "csrf-2") {
  let current = { ...session(), csrfToken: "csrf-1" };
  const life = lifetime(current);
  const onSignedOut = vi.fn();
  const onSessionChanged = vi.fn();
  const calls: { url: string; init: RequestInit | undefined }[] = [];
  const fetchFn = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: input instanceof Request ? input.url : input.toString(), init });
    const next = responses.shift();
    return Promise.resolve(next ?? ok());
  });
  const hooks: TransportHooks = {
    lifetime: life, getSession: () => current,
    reloadSession: vi.fn(() => {
      if (reloadTo !== null) current = { ...current, csrfToken: reloadTo };
      return Promise.resolve(reloadTo === null ? null : current);
    }),
    invalidate: (cause) => { if (cause === "signed_out") onSignedOut(); else onSessionChanged(); life.invalidate(cause); },
    onActivity: vi.fn(),
  };
  const transport = createFortTransport(hooks, fetchFn);
  const client = createClient(SystemService, transport);
  return { client, calls, hooks: { ...hooks, onSignedOut, onSessionChanged }, transport };
}

function header(init: RequestInit | undefined, name: string): string | null {
  return new Headers(init?.headers).get(name);
}

group("transport", () => {
  it("sends binary gRPC-web to the page's origin with the CSRF header and the cookie", async () => {
    const { client, calls } = setup([ok()]);
    const res = await client.health({});
    expect(res.version).toBe("0.1.0");
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(`${location.origin}/fort.v1.SystemService/Health`);
    expect(header(calls[0]!.init, "x-fort-csrf")).toBe("csrf-1");
    expect(header(calls[0]!.init, "content-type")).toBe("application/grpc-web+proto");
    expect(calls[0]!.init?.credentials).toBe("same-origin");
  });

  it("goes to sign-in on a 401 from the guard", async () => {
    const { client, hooks } = setup([guardResponse(401)]);
    await expect(client.health({})).rejects.toThrow();
    expect(hooks.onSignedOut).toHaveBeenCalledTimes(1);
    expect(hooks.onActivity).not.toHaveBeenCalled();
  });

  it("goes to sign-in when the API rejects the bearer (gRPC UNAUTHENTICATED)", async () => {
    const { client, hooks } = setup([
      grpcWebResponse(null, new ConnectError("token expired", Code.Unauthenticated)),
    ]);
    await expect(client.health({})).rejects.toThrow();
    expect(hooks.onSignedOut).toHaveBeenCalledTimes(1);
  });

  it("goes to sign-in when UNAUTHENTICATED arrives in a stream's trailers", async () => {
    const upsert = toBinary(
      WatchAgentsResponseSchema,
      create(WatchAgentsResponseSchema, { resumeToken: "r", event: { case: "snapshotEnd", value: {} } }),
    );
    const { hooks, transport } = setup([
      grpcWebResponse(upsert, new ConnectError("session ended", Code.Unauthenticated)),
    ]);
    const seen: string[] = [];
    const watch = async () => {
      for await (const res of createClient(AgentService, transport).watchAgents({})) seen.push(res.resumeToken);
    };
    await expect(watch()).rejects.toMatchObject({ code: Code.Canceled });
    expect(seen).toEqual(["r"]); // the message before the trailer still arrived
    expect(hooks.onSignedOut).toHaveBeenCalledTimes(1);
  });

  it("doesn't sign out when a stream ends with another error", async () => {
    const { hooks, transport } = setup([grpcWebResponse(null, new ConnectError("gone", Code.Unavailable))]);
    const watch = async () => {
      const all = [];
      for await (const res of createClient(AgentService, transport).watchAgents({})) all.push(res);
      return all;
    };
    await expect(watch()).rejects.toMatchObject({ code: Code.Unavailable });
    expect(hooks.onSignedOut).not.toHaveBeenCalled();
  });

  it("reloads the CSRF token once on a 403 and resends once with the new token", async () => {
    const { client, calls, hooks } = setup([guardResponse(403), ok()]);
    await expect(client.health({})).resolves.toBeDefined();
    expect(hooks.reloadSession).toHaveBeenCalledTimes(1);
    expect(calls.map((c) => header(c.init, "x-fort-csrf"))).toEqual(["csrf-1", "csrf-2"]);
    expect(hooks.onSessionChanged).not.toHaveBeenCalled();
  });

  it("shows 'session changed' when the 403 survives the reload", async () => {
    const { client, calls, hooks } = setup([guardResponse(403), guardResponse(403)]);
    await expect(client.health({})).rejects.toThrow();
    expect(calls).toHaveLength(2);
    expect(hooks.onSessionChanged).toHaveBeenCalledTimes(1);
  });

  it("doesn't resend when the reload gives no new token", async () => {
    const { client, calls, hooks } = setup([guardResponse(403)], null);
    await expect(client.health({})).rejects.toThrow();
    expect(calls).toHaveLength(1);
    expect(hooks.onSessionChanged).toHaveBeenCalledTimes(1);
  });

  it("counts unary calls as activity, never server-streaming ones", async () => {
    const { client, hooks } = setup([ok()]);
    await client.health({});
    expect(hooks.onActivity).toHaveBeenCalledTimes(1);
    expect(STREAMING_PATHS.has("/fort.v1.AgentService/WatchAgents")).toBe(true);
    expect(STREAMING_PATHS.has("/fort.v1.ApprovalService/WatchApprovals")).toBe(true);
    expect(STREAMING_PATHS.has("/fort.v1.ToolService/GetToolLogs")).toBe(true);
    expect(STREAMING_PATHS.has("/fort.v1.LedgerService/ExportLedger")).toBe(true);
    expect(STREAMING_PATHS.has("/fort.v1.SystemService/Health")).toBe(false);
  });
});

group("errors", () => {
  it("maps ErrorDetail from grpc-status-details-bin", async () => {
    const detail = create(ErrorDetailSchema, {
      code: ErrorCode.PERMISSION_DENIED,
      message: "You need agents:stop on project billing.",
      reason: "missing_permission",
      requestId: "req_01",
      missingPermissions: [{ permission: "agents:stop", scope: "project:billing" }],
    });
    const { client } = setup([
      grpcWebResponse(
        null,
        new ConnectError("ignored", Code.PermissionDenied, undefined, [
          { desc: ErrorDetailSchema, value: detail },
        ]),
      ),
    ]);
    const error = await client.health({}).then(
      () => undefined,
      (e: unknown) => toFortError(e),
    );
    expect(error?.code).toBe(ErrorCode.PERMISSION_DENIED);
    expect(error?.grpcCode).toBe(Code.PermissionDenied);
    expect(error?.reason).toBe("missing_permission");
    expect(error?.missingPermissions[0]?.permission).toBe("agents:stop");
    expect(error && describe(error)).toBe("You need agents:stop on project billing. (request req_01)");
  });

  it("never shows raw transport text when there is no ErrorDetail", () => {
    const error = toFortError(new ConnectError("<b>upstream</b> stack trace", Code.Unavailable));
    expect(error.code).toBe(ErrorCode.RUNTIME_UNAVAILABLE);
    expect(error.message).toBe("Fort is unavailable. Try again.");
    expect(error.requestId).toBeUndefined();
    expect(toFortError(new Error("boom")).message).toBe("Something went wrong in Fort.");
  });
});
