// Deliberately ignore abort at the transport boundary: the consumer must fence late work.
import { create, type MessageInitShape, type MessageShape } from "@bufbuild/protobuf";
import type { Transport } from "@connectrpc/connect";
import type { ReactNode } from "react";

import { ClientsProvider } from "../../src/api/clients.js";
import { type GetToolLogsRequest, GetToolLogsRequestSchema, type GetToolLogsResponse, GetToolLogsResponseSchema } from "../../src/gen/fort/v1/tool_service_pb.js";
import { fakeFortd } from "../projects/support.js";
import { lifetime, session } from "../support/session_fortd.js";

export function line(text: string, selected = false) {
  return create(GetToolLogsResponseSchema, { failedStartup: selected, part: { case: "chunk", value: new TextEncoder().encode(text + "\n") } });
}

type Event = { kind: "row"; value: GetToolLogsResponse } | { kind: "error"; error: unknown } | { kind: "end" };
function channel() {
  const queue: Event[] = [];
  let wake: (() => void) | undefined;
  const push = (event: Event) => { queue.push(event); wake?.(); wake = undefined; };
  async function* messages() {
    for (;;) {
      if (queue.length === 0) await new Promise<void>((resolve) => { wake = resolve; });
      const event = queue.shift();
      if (event === undefined) continue;
      if (event.kind === "end") return;
      if (event.kind === "error") throw event.error;
      yield event.value;
    }
  }
  return { messages: messages(), send: (value: GetToolLogsResponse) => { push({ kind: "row", value }); }, fail: (error: unknown) => { push({ kind: "error", error }); }, end: () => { push({ kind: "end" }); } };
}

export function scriptedLogs() {
  type Connection = ReturnType<typeof channel> & { request: GetToolLogsRequest; signal: AbortSignal };
  const connections: Connection[] = [];
  const base = fakeFortd().transport;
  const transport: Transport = {
    ...base,
    async stream(method, signal, _timeout, _header, input) {
      const request = await input[Symbol.asyncIterator]().next();
      if (request.done) throw new Error("missing fixture request");
      const connection = { ...channel(), request: create(GetToolLogsRequestSchema, request.value as MessageInitShape<typeof GetToolLogsRequestSchema>), signal: signal ?? new AbortController().signal };
      connections.push(connection);
      return { service: method.parent, method, stream: true, header: new Headers(), trailer: new Headers(), message: connection.messages as AsyncIterable<MessageShape<typeof method.output>> };
    },
  };
  return { transport, connections };
}

const providedSession = session();
const lifetimes = new WeakMap<Transport, ReturnType<typeof lifetime>>();
export function provided(transport: Transport, children: ReactNode) {
  let life = lifetimes.get(transport);
  if (life === undefined) {
    life = lifetime(providedSession);
    lifetimes.set(transport, life);
  }
  return <ClientsProvider transport={transport} session={providedSession} lifetime={life}>{children}</ClientsProvider>;
}
