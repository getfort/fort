// The shared agent watch (design/06 §3.15, API-008): resume from the last token; a delta-only
// resume keeps the list, a fresh snapshot replaces it; backoff grows and caps; a heartbeat gap
// counts as a dropped stream.
import type { MessageInitShape } from "@bufbuild/protobuf";
import { Code, ConnectError, createClient } from "@connectrpc/connect";
import { describe, expect, it, vi } from "vitest";

import { fakeTransport } from "../src/api/fake.js";
import { type Agent, AgentService, type WatchAgentsResponseSchema } from "../src/gen/fort/v1/agent_service_pb.js";
import { backoffMs, runAgentsWatch, type WatchTiming } from "../src/pages/agents/watch.js";
import { agent, idle } from "./support/stop_fixtures.js";

type Message = MessageInitShape<typeof WatchAgentsResponseSchema>;
/** One scripted connection: its messages, then how it ends. */
type Script = { readonly messages: readonly Message[]; readonly end: "error" | "close" | "hang" };

const up = (a: Agent, token: string): Message => ({ resumeToken: token, event: { case: "upsert", value: a } });
const end = (token: string): Message => ({ resumeToken: token, event: { case: "snapshotEnd", value: {} } });

function scripted(scripts: readonly Script[]) {
  const tokens: string[] = [];
  const client = createClient(
    AgentService,
    fakeTransport((router) => {
      router.service(AgentService, {
        async *watchAgents(req, ctx) {
          const script = scripts[tokens.length] ?? { messages: [], end: "hang" };
          tokens.push(req.resumeToken);
          for (const m of script.messages) yield m;
          if (script.end === "error") throw new ConnectError("dropped", Code.Unavailable);
          if (script.end === "hang") await idle(ctx.signal);
        },
      });
    }),
  );
  return { client, tokens };
}

function run(client: ReturnType<typeof scripted>["client"], timing: WatchTiming = { backoffMs: () => 0, heartbeatGapMs: 60_000 }) {
  const seen: { names: string[]; complete: boolean }[] = [];
  const status: boolean[] = [];
  const abort = new AbortController();
  void runAgentsWatch(
    client,
    "",
    { agents: (agents, complete) => seen.push({ names: agents.map((a) => a.name), complete }), status: (r) => status.push(r) },
    abort.signal,
    timing,
  );
  return { seen, status, abort, last: () => seen.at(-1) };
}

describe("agents_watch_resumes", () => {
  const a = agent("alpha");
  const b = agent("bravo");
  const c = agent("charlie");

  it("resumes from the last token; deltas apply, a fresh snapshot replaces the list", async () => {
    const { client, tokens } = scripted([
      { messages: [up(a, "b1.1"), up(b, "b1.2"), end("b1.2")], end: "error" },
      // Delta-only resume: the token was still valid.
      { messages: [up(c, "b1.3")], end: "close" },
      // The server answered the resume with a fresh snapshot: alpha was deleted and charlie's
      // permission revoked while the console was offline.
      { messages: [up(b, "b2.1"), end("b2.1")], end: "hang" },
    ]);
    const w = run(client);
    await vi.waitFor(() => { expect(tokens).toHaveLength(3); });
    await vi.waitFor(() => { expect(w.last()).toEqual({ names: ["bravo"], complete: true }); });
    expect(tokens).toEqual(["", "b1.2", "b1.3"]);
    expect(w.seen).toContainEqual({ names: ["alpha", "bravo", "charlie"], complete: true });
    expect(w.status).toContain(true);
    expect(w.status.at(-1)).toBe(false);
    w.abort.abort();
  });

  it("backs off 1, 2, 4 … 30 s and starts over after a message", async () => {
    expect([0, 1, 2, 3, 4, 5, 6, 9].map(backoffMs)).toEqual([1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000, 30_000]);
    const attempts: number[] = [];
    const { client, tokens } = scripted([
      { messages: [], end: "error" },
      { messages: [], end: "error" },
      { messages: [], end: "error" },
      { messages: [up(a, "t.1"), end("t.1")], end: "error" },
      { messages: [], end: "hang" },
    ]);
    const w = run(client, { backoffMs: (n) => { attempts.push(n); return 0; }, heartbeatGapMs: 60_000 });
    await vi.waitFor(() => { expect(tokens).toHaveLength(5); });
    expect(attempts).toEqual([0, 1, 2, 0]);
    expect(tokens.at(-1)).toBe("t.1");
    w.abort.abort();
  });

  it("treats a heartbeat gap as a drop and resumes", async () => {
    const { client, tokens } = scripted([{ messages: [up(a, "h.1"), end("h.1")], end: "hang" }]);
    const w = run(client, { backoffMs: () => 0, heartbeatGapMs: 40 });
    await vi.waitFor(() => { expect(tokens.length).toBeGreaterThanOrEqual(2); });
    expect(tokens.slice(0, 2)).toEqual(["", "h.1"]);
    w.abort.abort();
  });
});
