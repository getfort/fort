// Project names and permission checks shared by the Projects, Tools and Providers pages. The
// Tools and Providers pages call ListProjects too (coordinator decision 2a on PR #181); without
// projects:read they fall back to project ids.
import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { IdentityService, type WhoAmIResponse } from "../../gen/fort/v1/identity_service_pb.js";
import { type Project, ProjectService } from "../../gen/fort/v1/project_service_pb.js";
import { pageSize, type PagedList, usePagedList } from "./listAll.js";

/** Every project, page by page. */
export function useProjects(): PagedList<Project> {
  const client = useClient(ProjectService);
  return usePagedList("projects", async (token, signal) => {
    const res = await client.listProjects({ pageSize, pageToken: token }, { signal });
    return { items: res.projects, next: res.nextPageToken };
  });
}

/** A project's name from its id, or the id when the name isn't known. */
export function nameOf(projects: readonly Project[] | undefined, id: string): string {
  return projects?.find((p) => p.id === id)?.name ?? id;
}

/** The signed-in principal's `WhoAmI`, loaded once. */
export function useWhoAmI(): WhoAmIResponse | undefined {
  const identity = useClient(IdentityService);
  return useRpc("whoami", (signal) => identity.whoAmI({}, { signal })).data;
}

/** True when `me` holds `permission` globally or on project `projectId` (design/05 §2.1).
 *  Cosmetic only: fortd decides every call (CON-009). */
export function canIn(me: WhoAmIResponse | undefined, permission: string, projectId: string): boolean {
  return (me?.effectivePermissions ?? []).some(
    (p) => p.permission === permission && (p.scope === "global" || p.scope === `project:${projectId}`),
  );
}
