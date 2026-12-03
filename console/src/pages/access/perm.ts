// What the signed-in person may do on the Access page, from `WhoAmI.effective_permissions` at
// global scope (design/05 §2.11: every identity permission is global-only). Hiding a control is
// cosmetic: the server always decides (CON-009).
import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { IdentityService, type WhoAmIResponse } from "../../gen/fort/v1/identity_service_pb.js";
import { useRefreshKey } from "./useAction.js";

/** The 23 catalogue permissions (design/05 §2.11), in catalogue order. */
export const PERMISSIONS = [
  "projects:read", "projects:create", "projects:delete",
  "agents:read", "agents:create", "agents:delete", "agents:restart", "agents:stop",
  "tools:read", "tools:manage",
  "policy:read", "policy:apply",
  "approvals:read", "approvals:decide",
  "ledger:read", "ledger:export",
  "providers:read", "providers:manage",
  "identities:read", "identities:manage",
  "roles:manage",
  "system:read", "system:admin",
] as const;

/** Permissions no project-scoped binding grants (RBAC-009). */
export const GLOBAL_ONLY: ReadonlySet<string> = new Set([
  "projects:create", "identities:read", "identities:manage", "roles:manage", "system:read", "system:admin",
]);

/** The Access page's checks. */
export interface AccessPerms {
  readonly loaded: boolean;
  readonly who: WhoAmIResponse | undefined;
  /** `identities:read`: the tables. */
  readonly canRead: boolean;
  /** `identities:manage`: principals, service accounts and tokens. */
  readonly canManage: boolean;
  /** `roles:manage`: roles and bindings. */
  readonly canRoles: boolean;
}

/** The checks over a `WhoAmI` answer. */
function accessPermsOf(who: WhoAmIResponse | undefined): AccessPerms {
  const has = (permission: string) =>
    who?.effectivePermissions.some((p) => p.permission === permission && p.scope === "global") ?? false;
  return {
    loaded: who !== undefined,
    who,
    canRead: has("identities:read"),
    canManage: has("identities:manage"),
    canRoles: has("roles:manage"),
  };
}

/** The signed-in person's Access permissions. Nothing is granted until `WhoAmI` answers. It is
 *  read again after every write, so removing your own binding also takes its controls away. */
export function useAccessPerms(): AccessPerms & { readonly failed: boolean } {
  const identity = useClient(IdentityService);
  const refresh = useRefreshKey();
  const who = useRpc(`whoami:${String(refresh)}`, (signal) => identity.whoAmI({}, { signal }));
  return { ...accessPermsOf(who.data), failed: who.error !== undefined };
}
