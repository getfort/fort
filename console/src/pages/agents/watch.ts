// One live agent list (design/06 §3.15, API-008), shared by the Overview, Agents and Agent pages
// and the stop dialog. A dropped stream resumes from the last `resume_token`; a resume the server
// answers with a fresh snapshot replaces the list, so agents deleted or newly forbidden while
// offline disappear.
import type { Client } from "@connectrpc/connect";
import { useEffect, useState } from "react";

import { useClient } from "../../api/clients.js";
import { type FortError, toFortError } from "../../api/errors.js";
import { type Agent, AgentService } from "../../gen/fort/v1/agent_service_pb.js";

/** What a page sees of the watch. */
export interface AgentsWatch {
  readonly agents: readonly Agent[];
  /** The first full snapshot has arrived. */
  readonly complete: boolean;
  readonly reconnecting: boolean;
  readonly error: FortError | undefined;
}

/** Reconnect delays and the heartbeat gap that counts as a dropped stream.
 * @public (unit-tested) */
export interface WatchTiming {
  readonly backoffMs: (attempt: number) => number;
  readonly heartbeatGapMs: number;
}

/** 1 s, 2 s, 4 s … capped at 30 s.
 * @public (unit-tested) */
export function backoffMs(attempt: number): number {
  return Math.min(30_000, 1_000 * 2 ** Math.max(0, attempt));
}

const TIMING: WatchTiming = { backoffMs, heartbeatGapMs: 60_000 };

/** Where the loop reports to. */
interface WatchSink {
  readonly agents: (agents: readonly Agent[], complete: boolean) => void;
  readonly status: (reconnecting: boolean, error: FortError | undefined) => void;
}

function byName(a: Agent, b: Agent): number {
  return a.projectName.localeCompare(b.projectName) || a.name.localeCompare(b.name);
}

/** Read through a call: the signal changes while the loop awaits. */
const aborted = (signal: AbortSignal) => signal.aborted;

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    signal.addEventListener("abort", () => { clearTimeout(timer); resolve(); }, { once: true });
  });
}

/** Runs the watch until `signal` aborts.
 * @public (unit-tested) */
export async function runAgentsWatch(
  client: Client<typeof AgentService>,
  project: string,
  sink: WatchSink,
  signal: AbortSignal,
  timing: WatchTiming = TIMING,
): Promise<void> {
  const live = new Map<string, Agent>();
  let complete = false;
  let token = "";
  let attempt = 0;
  const emit = () => { sink.agents([...live.values()].sort(byName), complete); };
  while (!signal.aborted) {
    const conn = new AbortController();
    const drop = () => { conn.abort(); };
    signal.addEventListener("abort", drop, { once: true });
    let gap: ReturnType<typeof setTimeout> | undefined;
    const arm = () => {
      clearTimeout(gap);
      gap = setTimeout(drop, timing.heartbeatGapMs);
    };
    // The upserts of this connection: a full snapshot when it ends with `snapshot_end`.
    let staging: Map<string, Agent> | null = new Map();
    let error: FortError | undefined;
    try {
      arm();
      for await (const res of client.watchAgents({ project, resumeToken: token }, { signal: conn.signal })) {
        arm();
        if (res.resumeToken !== "") token = res.resumeToken;
        if (attempt > 0) sink.status(false, undefined);
        attempt = 0;
        const event = res.event;
        if (event.case === "upsert") {
          live.set(event.value.id, event.value);
          staging?.set(event.value.id, event.value);
          emit();
        } else if (event.case === "removedAgentId") {
          live.delete(event.value);
          staging?.delete(event.value);
          emit();
        } else if (event.case === "snapshotEnd") {
          if (staging !== null) {
            live.clear();
            for (const [id, agent] of staging) live.set(id, agent);
          }
          staging = null;
          complete = true;
          emit();
        }
      }
    } catch (e) {
      error = toFortError(e);
    } finally {
      clearTimeout(gap);
      signal.removeEventListener("abort", drop);
    }
    if (aborted(signal)) return;
    sink.status(true, error);
    await sleep(timing.backoffMs(attempt), signal);
    attempt += 1;
  }
}

const EMPTY: AgentsWatch = { agents: [], complete: false, reconnecting: false, error: undefined };

/** The live agents, optionally of one project (its name). */
export function useAgentsWatch({ project = "" }: { readonly project?: string } = {}): AgentsWatch {
  const client = useClient(AgentService);
  const [state, setState] = useState<{ key: string; watch: AgentsWatch }>({ key: project, watch: EMPTY });
  useEffect(() => {
    const abort = new AbortController();
    const update = (patch: Partial<AgentsWatch>) => {
      setState((s) => ({ key: project, watch: { ...(s.key === project ? s.watch : EMPTY), ...patch } }));
    };
    void runAgentsWatch(
      client,
      project,
      {
        agents: (agents, complete) => { update({ agents, complete }); },
        status: (reconnecting, error) => { update({ reconnecting, error }); },
      },
      abort.signal,
    );
    return () => { abort.abort(); };
  }, [client, project]);
  return state.key === project ? state.watch : EMPTY;
}
