// Names for agent streams (coordinator's Q2 (a) on PR #182): `ListAgents` maps
// `agent:<id>` to "project/name". Without `agents:read`, or on any error, raw ids show.
import { useMemo } from "react";

import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { type Agent, AgentService } from "../../gen/fort/v1/agent_service_pb.js";

const MAX_PAGES = 20;

/** `agent:<id>` → `project/name`; empty until loaded or when unavailable. */
export function useAgentNames(): ReadonlyMap<string, string> {
  const client = useClient(AgentService);
  const res = useRpc("agent-names", async (signal) => {
    const out: Agent[] = [];
    let pageToken = "";
    for (let page = 0; page < MAX_PAGES; page++) {
      const r = await client.listAgents({ pageSize: 1000, pageToken }, { signal });
      out.push(...r.agents);
      pageToken = r.nextPageToken;
      if (pageToken === "") break;
    }
    return out;
  });
  return useMemo(() => new Map((res.data ?? []).map((a) => [`agent:${a.id}`, `${a.projectName}/${a.name}`])), [res.data]);
}

/** A stream's label: the agent's name when known, else the stream id. */
export function streamLabel(stream: string, names: ReadonlyMap<string, string>): string {
  return names.get(stream) ?? stream;
}
