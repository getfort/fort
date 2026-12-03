// The console's transport (design/17 §2.2, §3.3): gRPC-web, binary only, to the page's own
// origin, with the session cookie and the `x-fort-csrf` header on every call.
import type { DescService } from "@bufbuild/protobuf";
import { Code, ConnectError, type Interceptor, type Transport } from "@connectrpc/connect";
import { createGrpcWebTransport } from "@connectrpc/connect-web";

import { AgentService } from "../gen/fort/v1/agent_service_pb.js";
import { ApprovalService } from "../gen/fort/v1/approval_service_pb.js";
import { IdentityService } from "../gen/fort/v1/identity_service_pb.js";
import { LedgerService } from "../gen/fort/v1/ledger_service_pb.js";
import { PolicyService } from "../gen/fort/v1/policy_service_pb.js";
import { ProjectService } from "../gen/fort/v1/project_service_pb.js";
import { ProviderService } from "../gen/fort/v1/provider_service_pb.js";
import { SystemService } from "../gen/fort/v1/system_service_pb.js";
import { ToolService } from "../gen/fort/v1/tool_service_pb.js";

import { type EndCause, type SessionLifetime, untilAborted } from "./lifetime.js";
import { parseSessionGeneration, type Session } from "./session.js";

/** Every `fort.v1` service. */
const SERVICES: readonly DescService[] = [
  AgentService,
  ApprovalService,
  IdentityService,
  LedgerService,
  PolicyService,
  ProjectService,
  ProviderService,
  SystemService,
  ToolService,
];

/** Request paths of the methods whose calls never count as activity: every server-streaming
 *  method (design/17 §3.2: an open watch doesn't keep a session alive), from the descriptors. */
export const STREAMING_PATHS: ReadonlySet<string> = new Set(
  SERVICES.flatMap((s) =>
    s.methods
      .filter((m) => m.methodKind === "server_streaming")
      .map((m) => `/${s.typeName}/${m.name}`),
  ),
);

/** All hooks close over exactly one entry, never the controller's replacement. */
export interface TransportHooks {
  readonly lifetime: SessionLifetime;
  readonly getSession: () => Session;
  readonly reloadSession: () => Promise<Session | null>;
  readonly invalidate: (cause: EndCause) => void;
  readonly onActivity: () => void;
}
const CSRF_HEADER = "x-fort-csrf";
const GENERATION_HEADER = "x-fort-session-generation";
function withCsrf(init: RequestInit | undefined, token: string, signal: AbortSignal): RequestInit {
  const headers = new Headers(init?.headers);
  headers.set(CSRF_HEADER, token);
  return { ...init, headers, signal, credentials: "same-origin", cache: "no-store" };
}
function requestPath(input: RequestInfo | URL): string {
  return new URL(input instanceof Request ? input.url : String(input), location.origin).pathname;
}
/** Refusals are handled before connect-web drops the HTTP status; never replay across entries. */
export function guardedFetch(hooks: TransportHooks, fetchFn: typeof fetch = fetch): typeof fetch {
  const life = hooks.lifetime;
  return async (input, init) => {
    life.assertCurrent();
    const signal = AbortSignal.any([life.signal, ...(init?.signal ? [init.signal] : [])]);
    const sent = hooks.getSession().csrfToken;
    const send = (token: string) => {
      life.assertCurrent();
      return untilAborted(fetchFn(input, withCsrf(init, token, signal)), signal);
    };
    let response = await send(sent);
    life.assertCurrent();
    if (response.status === 403) {
      const fresh = await hooks.reloadSession();
      life.assertCurrent();
      if (fresh !== null && fresh.sessionGeneration !== life.generation) hooks.invalidate("replacement");
      life.assertCurrent();
      if (fresh !== null && fresh.csrfToken !== sent) response = await send(fresh.csrfToken);
      life.assertCurrent();
      if (response.status === 403) hooks.invalidate("invalid");
    }
    life.assertCurrent();
    if (response.status === 401) hooks.invalidate("signed_out");
    life.assertCurrent();
    if (response.ok) {
      const generation = parseSessionGeneration(response.headers.get(GENERATION_HEADER));
      if (generation !== life.generation) {
        void response.body?.cancel().catch(() => undefined);
        hooks.invalidate(generation === undefined ? "invalid" : "replacement");
        life.assertCurrent();
      }
      if (!STREAMING_PATHS.has(requestPath(input))) hooks.onActivity();
    }
    life.assertCurrent();
    return response;
  };
}
function signOutInterceptor(hooks: TransportHooks): Interceptor {
  const report = (error: unknown) => {
    if (hooks.lifetime.isCurrent() && error instanceof ConnectError && error.code === Code.Unauthenticated) {
      hooks.invalidate("signed_out");
    }
  };
  async function* messages<T>(source: AsyncIterable<T>): AsyncGenerator<T> {
    try {
      yield* source;
    } catch (error) {
      report(error);
      throw error;
    }
  }
  return (next) => async (req) => {
    try {
      const res = await next(req);
      return res.stream ? { ...res, message: messages(res.message) } : res;
    } catch (error) {
      report(error);
      throw error;
    }
  };
}
/** Applies the same terminal fence to real, demo and in-process test transports. */
export function bindLifetime(transport: Transport, life: SessionLifetime): Transport {
  return {
    async unary(method, signal, timeout, headers, input, context) {
      life.assertCurrent();
      const combined = AbortSignal.any([life.signal, ...(signal ? [signal] : [])]);
      const response = await untilAborted(transport.unary(method, combined, timeout, headers, input, context), combined);
      life.assertCurrent();
      return response;
    },
    async stream(method, signal, timeout, headers, input, context) {
      life.assertCurrent();
      const combined = AbortSignal.any([life.signal, ...(signal ? [signal] : [])]);
      const response = await untilAborted(transport.stream(method, combined, timeout, headers, input, context), combined);
      life.assertCurrent();
      const source = response.message;
      async function* guarded() {
        const iterator = source[Symbol.asyncIterator]();
        try {
          for (;;) {
            life.assertCurrent();
            const next = await untilAborted(iterator.next(), combined);
            life.assertCurrent();
            if (next.done) return;
            yield next.value;
          }
        } finally {
          void iterator.return?.().catch(() => undefined);
        }
      }
      return { ...response, message: guarded() };
    },
  };
}
/** The production transport owns its entry for its entire lifetime. */
export function createFortTransport(hooks: TransportHooks, fetchFn?: typeof fetch): Transport {
  return bindLifetime(createGrpcWebTransport({
    baseUrl: location.origin,
    useBinaryFormat: true,
    fetch: guardedFetch(hooks, fetchFn),
    interceptors: [signOutInterceptor(hooks)],
  }), hooks.lifetime);
}
