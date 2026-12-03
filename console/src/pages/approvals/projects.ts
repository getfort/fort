// Project names for the queue and the detail (coordinator, PR #177): ListProjects, every page, read
// once. Without projects:read, or while it loads, a project shows as its id.
import { useCallback } from "react";

import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { ProjectService } from "../../gen/fort/v1/project_service_pb.js";

const MAX_PAGES = 25;

/** A function from project id to its name, falling back to the id. */
export function useProjectNames(): (projectId: string) => string {
  const client = useClient(ProjectService);
  const names = useRpc("approval-project-names", async (signal) => {
    const out = new Map<string, string>();
    let token = "";
    for (let i = 0; i < MAX_PAGES; i++) {
      const res = await client.listProjects({ pageSize: 200, pageToken: token }, { signal });
      for (const p of res.projects) out.set(p.id, p.name);
      token = res.nextPageToken;
      if (token === "") break;
    }
    return out;
  }).data;
  return useCallback((projectId: string) => names?.get(projectId) ?? projectId, [names]);
}
