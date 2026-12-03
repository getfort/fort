// M22i's demo IdentityService (decision M22i 1a 2a): a mutable store behind every Access read and
// write except `whoAmI` (M22d's, in services.ts). It refuses as fortd would where the video can
// show it: last admin (RBAC-007), built-in roles, name rules, TTL bounds, 10 active tokens.
// Issued tokens are `fort_demo_` plus random letters; only their TokenInfo is kept.
import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { timestampFromMs, timestampMs } from "@bufbuild/protobuf/wkt";
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect";

import { ErrorCode, ErrorDetailSchema, PrincipalKind } from "../gen/fort/v1/common_pb.js";
import {
  type EffectivePermission,
  EffectivePermissionSchema,
  type IdentityService,
  type Principal,
  PrincipalSchema,
  type RoleBinding,
  RoleBindingSchema,
  RoleSchema,
  type Subject,
  TokenInfoSchema,
  type WhoAmIResponse,
} from "../gen/fort/v1/identity_service_pb.js";
import { GLOBAL_ONLY, PERMISSIONS } from "../pages/access/perm.js";
import { accessSeed } from "./seed-access.js";
import type { DemoSeed } from "./seed.js";

const NAME = /^[a-z][a-z0-9-]{1,62}$/;
const HOUR_S = 3_600;
const MAX_TTL_S = 365 * 24 * HOUR_S;
const DEFAULT_TTL_S = 90 * 24 * HOUR_S;
const MAX_ACTIVE = 10;

/** What the demo admin (a global `system:admin`) holds on top: the Access page's permissions.
 *  Everyone else, Sara included, gets nothing here. */
export function accessPermissions(user: WhoAmIResponse): EffectivePermission[] {
  const admin = user.effectivePermissions.some((p) => p.permission === "system:admin" && p.scope === "global");
  return admin ? ["identities:read", "identities:manage", "roles:manage"].map((permission) => create(EffectivePermissionSchema, { permission, scope: "global" })) : [];
}

function fail(code: Code, detail: MessageInitShape<typeof ErrorDetailSchema>, message: string): ConnectError {
  return new ConnectError(message, code, undefined, [{ desc: ErrorDetailSchema, value: create(ErrorDetailSchema, { message, ...detail }) }]);
}
const invalid = (field: string, description: string) =>
  fail(Code.InvalidArgument, { code: ErrorCode.INVALID_REQUEST, fieldViolations: [{ field, description }] }, "Fort refused the request as invalid.");
const notFound = (what: string) => fail(Code.NotFound, { code: ErrorCode.NOT_FOUND }, `${what} not found.`);
const lastAdmin = () => fail(Code.FailedPrecondition, { code: ErrorCode.LAST_ADMIN, reason: "last_admin" }, "This would leave no global admin.");

/** One page of `items` from an offset token. */
function page<T>(items: readonly T[], size: number, token: string): { items: T[]; next: string } {
  const from = token === "" ? 0 : Number(token);
  const n = size > 0 ? size : 100;
  const to = from + n;
  return { items: items.slice(from, to), next: to < items.length ? String(to) : "" };
}

/** `fort_demo_` and 32 random lowercase letters: obviously not a real credential. */
function demoToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return `fort_demo_${Array.from(bytes, (b) => String.fromCharCode(97 + (b % 26))).join("")}`;
}

/** The demo's identity store. */
class DemoAccess {
  readonly data: ReturnType<typeof accessSeed>;
  private seq = 100;

  constructor(private readonly seed: DemoSeed, private readonly granted: readonly EffectivePermission[], readonly me: string) {
    this.data = accessSeed(Date.now());
  }

  check(permission: string): void {
    if (!this.granted.some((p) => p.permission === permission && p.scope === "global")) {
      throw fail(Code.PermissionDenied, { code: ErrorCode.PERMISSION_DENIED, missingPermissions: [{ permission, scope: "global" }] }, `You need ${permission}.`);
    }
  }

  principal(id: string, kind?: PrincipalKind): Principal {
    const p = this.data.principals.find((x) => x.id === id && (kind === undefined || x.kind === kind));
    if (p === undefined) throw notFound(kind === PrincipalKind.SERVICE_ACCOUNT ? "Service account" : "Principal");
    return p;
  }

  /** RBAC-007: refuses when no enabled principal would keep a global `admin` binding. */
  guardAdmins(bindings: readonly RoleBinding[], disabled: ReadonlySet<string>): void {
    const holder = bindings.some((b) => {
      const k = b.subject?.kind;
      const id = k?.case === "userId" || k?.case === "serviceAccountId" ? k.value : undefined;
      return b.role === "admin" && b.scope === "global" && id !== undefined && !disabled.has(id) && this.data.principals.some((p) => p.id === id && !p.disabled);
    });
    if (!holder) throw lastAdmin();
  }

  replace(p: Principal, fields: Partial<Pick<Principal, "disabled">>): Principal {
    const next = create(PrincipalSchema, { ...p, ...fields });
    this.data.principals = this.data.principals.map((x) => (x.id === p.id ? next : x));
    return next;
  }

  nextId(prefix: string): string {
    this.seq += 1;
    return `${prefix}_demo_${String(this.seq)}`;
  }

  /** A binding subject as stored: an OIDC subject resolves to a user, or a new placeholder. */
  resolve(subject: Subject | undefined): MessageInitShape<typeof RoleBindingSchema>["subject"] {
    const k = subject?.kind;
    if (k === undefined || k.case === undefined) throw invalid("binding.subject", "a subject is required");
    if (k.case === "userId") return { kind: { case: "userId", value: this.principal(k.value, PrincipalKind.USER).id } };
    if (k.case === "serviceAccountId") return { kind: { case: "serviceAccountId", value: this.principal(k.value, PrincipalKind.SERVICE_ACCOUNT).id } };
    if (k.case === "group") return { kind: { case: "group", value: k.value } };
    const found = this.data.principals.find((p) => p.oidcIssuer === k.value.issuerName && p.oidcSubject === k.value.subject);
    if (found !== undefined) return { kind: { case: "userId", value: found.id } };
    const placeholder = create(PrincipalSchema, {
      id: this.nextId("usr"),
      kind: PrincipalKind.USER,
      display: k.value.subject,
      oidcIssuer: k.value.issuerName,
      oidcSubject: k.value.subject,
      placeholder: true,
      createdTime: timestampFromMs(Date.now()),
    });
    this.data.principals = [...this.data.principals, placeholder];
    return { kind: { case: "userId", value: placeholder.id } };
  }

  /** A project scope whose project doesn't exist. */
  unknownScope(scope: string): boolean {
    return scope !== "global" && !this.seed.projects.some((p) => scope === `project:${p.id}`);
  }
}

type Handlers = Omit<Partial<ServiceImpl<typeof IdentityService>>, "whoAmI">;

/** The IdentityService of the demo, except `whoAmI`. */
export function accessDemoHandlers(seed: DemoSeed, user: WhoAmIResponse): Handlers {
  const s = new DemoAccess(seed, [...user.effectivePermissions, ...accessPermissions(user)], user.principal?.id ?? "");
  const d = s.data;
  const now = () => timestampFromMs(Date.now());
  return {
    listPrincipals: (req) => {
      s.check("identities:read");
      const r = page(d.principals, req.pageSize, req.pageToken);
      return { principals: r.items, nextPageToken: r.next };
    },
    listRoles: () => {
      s.check("identities:read");
      return { roles: d.roles };
    },
    listRoleBindings: (req) => {
      s.check("identities:read");
      const all = d.bindings.filter((b) => req.project === "" || b.scope === `project:${req.project}`);
      const r = page(all, req.pageSize, req.pageToken);
      return { bindings: r.items, nextPageToken: r.next };
    },
    listTokens: (req) => {
      s.check("identities:read");
      const r = page(d.tokens.filter((t) => req.principalId === "" || t.principalId === req.principalId), req.pageSize, req.pageToken);
      return { tokens: r.items, nextPageToken: r.next };
    },
    createServiceAccount: (req) => {
      s.check("identities:manage");
      if (!NAME.test(req.name)) throw invalid("name", "lowercase letters, digits and dashes, 2–63 characters");
      if (d.principals.some((p) => p.name === req.name)) throw fail(Code.AlreadyExists, { code: ErrorCode.ALREADY_EXISTS }, "A service account with this name exists.");
      const principal = create(PrincipalSchema, { id: `sa_${req.name}`, kind: PrincipalKind.SERVICE_ACCOUNT, name: req.name, display: req.display !== "" ? req.display : req.name, createdTime: now() });
      d.principals = [...d.principals, principal];
      return { principal };
    },
    deleteServiceAccount: (req) => {
      s.check("identities:manage");
      const p = s.principal(req.principalId, PrincipalKind.SERVICE_ACCOUNT);
      const mine = (b: RoleBinding) => b.subject?.kind.case === "serviceAccountId" && b.subject.kind.value === p.id;
      const kept = d.bindings.filter((b) => !mine(b));
      s.guardAdmins(kept, new Set([p.id]));
      d.bindings = kept;
      d.tokens = d.tokens.map((t) => (t.principalId === p.id && t.revokedTime === undefined ? create(TokenInfoSchema, { ...t, revokedTime: now() }) : t));
      return { principal: s.replace(p, { disabled: true }) };
    },
    issueToken: (req) => {
      s.check("identities:manage");
      const p = s.principal(req.serviceAccountId, PrincipalKind.SERVICE_ACCOUNT);
      if (p.disabled) throw fail(Code.FailedPrecondition, { code: ErrorCode.INVALID_REQUEST, reason: "principal_disabled" }, "This service account is disabled.");
      const ttl = req.ttl === undefined ? DEFAULT_TTL_S : Number(req.ttl.seconds);
      if (ttl < HOUR_S || ttl > MAX_TTL_S) throw invalid("ttl", "between 1 hour and 365 days");
      const at = Date.now();
      const active = d.tokens.filter((t) => t.principalId === p.id && t.revokedTime === undefined && (t.expiresTime === undefined || timestampMs(t.expiresTime) > at));
      if (active.length >= MAX_ACTIVE) throw fail(Code.FailedPrecondition, { code: ErrorCode.INVALID_REQUEST, reason: "too_many_tokens" }, "This account already has 10 active tokens. Revoke one first.");
      const token = demoToken();
      const info = create(TokenInfoSchema, { id: s.nextId("tok"), principalId: p.id, prefix: token.slice(0, "fort_demo_".length + 6), description: req.description, createdTime: timestampFromMs(at), expiresTime: timestampFromMs(at + ttl * 1_000) });
      d.tokens = [...d.tokens, info];
      return { info, token };
    },
    revokeToken: (req) => {
      s.check("identities:manage");
      const t = d.tokens.find((x) => x.id === req.tokenId);
      if (t === undefined) throw notFound("Token");
      const info = t.revokedTime !== undefined ? t : create(TokenInfoSchema, { ...t, revokedTime: now() });
      d.tokens = d.tokens.map((x) => (x.id === t.id ? info : x));
      return { info };
    },
    disablePrincipal: (req) => {
      s.check("identities:manage");
      const p = s.principal(req.principalId);
      s.guardAdmins(d.bindings, new Set([p.id]));
      return { principal: s.replace(p, { disabled: true }) };
    },
    enablePrincipal: (req) => {
      s.check("identities:manage");
      return { principal: s.replace(s.principal(req.principalId), { disabled: false }) };
    },
    putRole: (req) => {
      s.check("roles:manage");
      const role = req.role;
      if (role === undefined || !NAME.test(role.name)) throw invalid("role.name", "lowercase letters, digits and dashes, 2–63 characters");
      if (d.roles.some((r) => r.name === role.name && r.builtin) || role.name.startsWith("builtin") || role.name.startsWith("arc-")) {
        throw fail(Code.FailedPrecondition, { code: ErrorCode.BUILTIN_ROLE, reason: "builtin_role" }, "Built-in roles can't be changed.");
      }
      const unknown = role.permissions.find((p) => !(PERMISSIONS as readonly string[]).includes(p));
      if (role.permissions.length === 0 || unknown !== undefined) throw invalid("role.permissions", unknown !== undefined ? `unknown permission ${unknown}` : "at least one permission");
      if (role.description.length > 256) throw invalid("role.description", "at most 256 characters");
      const next = create(RoleSchema, { name: role.name, description: role.description, permissions: PERMISSIONS.filter((p) => role.permissions.includes(p)) });
      d.roles = d.roles.some((r) => r.name === next.name) ? d.roles.map((r) => (r.name === next.name ? next : r)) : [...d.roles, next];
      return { role: next };
    },
    deleteRole: (req) => {
      s.check("roles:manage");
      const role = d.roles.find((r) => r.name === req.name);
      if (role === undefined) throw notFound("Role");
      if (role.builtin) throw fail(Code.FailedPrecondition, { code: ErrorCode.BUILTIN_ROLE, reason: "builtin_role" }, "Built-in roles can't be deleted.");
      if (d.bindings.some((b) => b.role === role.name)) throw fail(Code.FailedPrecondition, { code: ErrorCode.INVALID_REQUEST, reason: "role_in_use" }, "Bindings still use this role. Remove them first.");
      d.roles = d.roles.filter((r) => r.name !== role.name);
      return {};
    },
    bindRole: (req) => {
      s.check("roles:manage");
      const b = req.binding;
      const role = d.roles.find((r) => r.name === b?.role);
      if (b === undefined || role === undefined) throw notFound("Role");
      if (b.scope !== "global" && (!b.scope.startsWith("project:") || s.unknownScope(b.scope))) throw invalid("binding.scope", "global or project:<id> of an existing project");
      if (b.scope !== "global" && role.permissions.every((p) => GLOBAL_ONLY.has(p))) {
        throw fail(Code.InvalidArgument, { code: ErrorCode.INVALID_REQUEST, reason: "role_grants_nothing_at_project_scope" }, "The role grants nothing at project scope.");
      }
      const subject = s.resolve(b.subject);
      const binding = create(RoleBindingSchema, { id: s.nextId("rb"), role: role.name, scope: b.scope, subject, createdTime: now(), createdBy: s.me });
      const same = d.bindings.find((x) => x.role === binding.role && x.scope === binding.scope && JSON.stringify(x.subject?.kind) === JSON.stringify(binding.subject?.kind));
      if (same !== undefined) return { binding: same };
      d.bindings = [...d.bindings, binding];
      return { binding };
    },
    unbindRole: (req) => {
      s.check("roles:manage");
      if (!d.bindings.some((b) => b.id === req.bindingId)) throw notFound("Binding");
      const kept = d.bindings.filter((b) => b.id !== req.bindingId);
      s.guardAdmins(kept, new Set());
      d.bindings = kept;
      return {};
    },
  };
}
