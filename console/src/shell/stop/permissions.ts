// What the signed-in person may do, from `WhoAmI.effective_permissions` (design/17 §2.4). Hiding
// an action is cosmetic: the server always decides (CON-009). Scopes are in wire form: `global`
// or `project:<project id>`.
import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { type EffectivePermission, IdentityService } from "../../gen/fort/v1/identity_service_pb.js";

/** The checks the stop switch and the agent pages use. */
export interface Permissions {
  readonly loaded: boolean;
  readonly can: (permission: string, scope: string) => boolean;
  /** `agents:stop` for the project with this id, or globally. */
  readonly canStop: (projectId: string) => boolean;
  /** `agents:restart` for the project with this id, or globally. */
  readonly canRestart: (projectId: string) => boolean;
  /** `agents:stop` at global scope (STP-004). */
  readonly canStopAll: boolean;
  /** `system:admin`: release (STP-004). */
  readonly isAdmin: boolean;
}

/** The checks over `granted`. */
function permissionsOf(granted: readonly EffectivePermission[] | undefined): Permissions {
  const list = granted ?? [];
  const can = (permission: string, scope: string) =>
    list.some((g) => g.permission === permission && (g.scope === "global" || g.scope === scope));
  return {
    loaded: granted !== undefined,
    can,
    canStop: (projectId) => can("agents:stop", `project:${projectId}`),
    canRestart: (projectId) => can("agents:restart", `project:${projectId}`),
    canStopAll: can("agents:stop", "global"),
    isAdmin: can("system:admin", "global"),
  };
}

/** The signed-in person's permissions. Nothing is granted until `WhoAmI` answers. */
export function usePermissions(): Permissions {
  const identity = useClient(IdentityService);
  const who = useRpc("whoami", (signal) => identity.whoAmI({}, { signal }));
  return permissionsOf(who.data?.effectivePermissions);
}
