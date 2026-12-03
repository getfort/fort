// Whether to offer Approve and Deny. Cosmetic only: fortd decides every call (CON-009).
import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { IdentityService, type WhoAmIResponse } from "../../gen/fort/v1/identity_service_pb.js";

/** True when `me` holds `approvals:decide` globally or on project `projectId` (design/05 §2.1). */
export function canDecide(me: WhoAmIResponse | undefined, projectId: string): boolean {
  return (me?.effectivePermissions ?? []).some(
    (p) => p.permission === "approvals:decide" && (p.scope === "global" || p.scope === `project:${projectId}`),
  );
}

/** The signed-in principal's `WhoAmI`, loaded once. */
export function useWhoAmI(): WhoAmIResponse | undefined {
  const identity = useClient(IdentityService);
  return useRpc("whoami", (signal) => identity.whoAmI({}, { signal })).data;
}
