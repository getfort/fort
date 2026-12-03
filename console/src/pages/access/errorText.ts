// Identity refusals in plain words (design/05 §2.12, §3.8, §3.9). Everything else uses the
// server's own safe message through `describe`.
import { describe, type FortError } from "../../api/errors.js";
import { ErrorCode } from "../../gen/fort/v1/common_pb.js";

const REASONS: Record<string, string> = {
  last_admin: "This would leave no global admin (RBAC-007). Grant admin to someone else first.",
  escalation: "You can't grant more than you hold (RBAC-008).",
  role_grants_nothing_at_project_scope: "This role has only global permissions, so it grants nothing in one project. Bind it everywhere or pick another role.",
  reserved_scope: "That scope is reserved and can't be bound.",
};

/** The sentence the Access page shows for `err`. */
export function errorText(err: FortError): string {
  const known = REASONS[err.reason];
  if (known !== undefined) return known;
  if (err.code === ErrorCode.LAST_ADMIN) return REASONS["last_admin"] ?? "";
  if (err.code === ErrorCode.ROLE_ESCALATION) return REASONS["escalation"] ?? "";
  if (err.code === ErrorCode.BUILTIN_ROLE) return "Built-in roles can't be changed or deleted.";
  if (err.fieldViolations.length > 0) {
    return `${err.message} ${err.fieldViolations.map((v) => `${v.field}: ${v.description}`).join("; ")}`;
  }
  return describe(err);
}
