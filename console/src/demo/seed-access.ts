// M22i's demo data (decision M22i 1a 2a): the principals, roles, bindings and tokens of the Access
// page. Every person, account and token is invented. Tokens appear as prefixes only, in the
// obviously fake `fort_demo_` form; no secret exists anywhere in the demo's data.
import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";

import { PrincipalKind } from "../gen/fort/v1/common_pb.js";
import {
  type Principal,
  PrincipalSchema,
  type Role,
  type RoleBinding,
  RoleBindingSchema,
  RoleSchema,
  type SubjectSchema,
  type TokenInfo,
  TokenInfoSchema,
} from "../gen/fort/v1/identity_service_pb.js";
import { PERMISSIONS } from "../pages/access/perm.js";

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

/** The Access page's demo data at one moment. */
export interface AccessSeed {
  principals: Principal[];
  roles: Role[];
  bindings: RoleBinding[];
  tokens: TokenInfo[];
}

/** design/05 §2.11's built-in roles. */
const BUILTIN: Record<string, readonly string[]> = {
  admin: PERMISSIONS,
  operator: ["projects:read", "agents:read", "agents:create", "agents:delete", "agents:restart", "agents:stop", "tools:read", "tools:manage", "policy:read", "policy:apply", "approvals:read", "approvals:decide", "ledger:read", "providers:read"],
  approver: ["approvals:read", "approvals:decide", "agents:read", "tools:read", "ledger:read", "projects:read"],
  viewer: ["projects:read", "agents:read", "tools:read", "policy:read", "approvals:read", "ledger:read", "providers:read", "identities:read", "system:read"],
};

const DESCRIPTIONS: Record<string, string> = {
  admin: "Everything, everywhere. Keep at least one.",
  operator: "Runs agents and tools, applies policy, decides approvals.",
  approver: "Decides approvals and reads what they concern.",
  viewer: "Reads everything except secrets.",
};

/** `[id, display, subject, seen minutes ago, created days ago]` of the OIDC users. */
const USERS: readonly (readonly [string, string, string, number, number])[] = [
  ["usr_dev", "Dev Patel", "dev@acme.io", 0, 62],
  ["usr_sara", "Sara Haddad", "sara@acme.io", 3, 58],
  ["usr_omar", "Omar Khalil", "omar@acme.io", 41, 51],
  ["usr_lina", "Lina Park", "lina@acme.io", 140, 33],
];

const user = (id: string): MessageInitShape<typeof SubjectSchema> => ({ kind: { case: "userId", value: id } });
const account = (id: string): MessageInitShape<typeof SubjectSchema> => ({ kind: { case: "serviceAccountId", value: id } });

/** The demo's Access data at `now`. */
export function accessSeed(now: number): AccessSeed {
  const ago = (ms: number) => timestampFromMs(now - ms);
  const principals = [
    ...USERS.map(([id, display, subject, seen, created]) =>
      create(PrincipalSchema, { id, kind: PrincipalKind.USER, display, oidcIssuer: "acme", oidcSubject: subject, createdTime: ago(created * DAY), lastSeenTime: ago(seen * MIN) }),
    ),
    create(PrincipalSchema, { id: "usr_noor", kind: PrincipalKind.USER, display: "noor@acme.io", oidcIssuer: "acme", oidcSubject: "noor@acme.io", placeholder: true, createdTime: ago(2 * DAY) }),
    create(PrincipalSchema, { id: "sa_ci-deployer", kind: PrincipalKind.SERVICE_ACCOUNT, name: "ci-deployer", display: "CI deployer", createdTime: ago(40 * DAY), lastSeenTime: ago(12 * MIN) }),
    create(PrincipalSchema, { id: "sa_bootstrap-admin", kind: PrincipalKind.SERVICE_ACCOUNT, name: "bootstrap-admin", display: "Bootstrap admin", disabled: true, createdTime: ago(62 * DAY), lastSeenTime: ago(62 * DAY) }),
  ];
  const roles = [
    ...Object.entries(BUILTIN).map(([name, permissions]) => create(RoleSchema, { name, permissions: [...permissions], builtin: true, description: DESCRIPTIONS[name] ?? "" })),
    create(RoleSchema, {
      name: "incident-responder",
      description: "On-call: reads everything, stops and restarts agents, decides approvals.",
      permissions: ["projects:read", "agents:read", "agents:restart", "agents:stop", "approvals:read", "approvals:decide", "ledger:read"],
    }),
  ];
  const binding = (id: string, role: string, scope: string, subject: MessageInitShape<typeof SubjectSchema>, days: number, by: string, stale = false) =>
    create(RoleBindingSchema, { id, role, scope, subject, stale, createdTime: ago(days * DAY), createdBy: by });
  const bindings = [
    binding("rb_9", "admin", "global", user("usr_dev"), 62, "sa_bootstrap-admin"),
    binding("rb_10", "admin", "global", account("sa_bootstrap-admin"), 62, "break-glass:0"),
    binding("rb_1", "approver", "project:prj_platform-ops", user("usr_sara"), 58, "usr_dev"),
    binding("rb_2", "operator", "project:prj_platform-ops", user("usr_sara"), 58, "usr_dev"),
    binding("rb_3", "operator", "project:prj_billing", user("usr_sara"), 44, "usr_dev"),
    binding("rb_4", "operator", "project:prj_billing", user("usr_omar"), 51, "usr_dev"),
    binding("rb_5", "approver", "project:prj_platform-ops", { kind: { case: "group", value: { issuerName: "acme", name: "sre-oncall" } } }, 30, "usr_dev"),
    binding("rb_6", "operator", "project:prj_billing", account("sa_ci-deployer"), 40, "usr_dev"),
    binding("rb_7", "incident-responder", "project:prj_data", user("usr_noor"), 2, "usr_dev"),
    binding("rb_8", "viewer", "project:prj_retired", user("usr_lina"), 33, "usr_dev", true),
  ];
  const token = (id: string, principalId: string, prefix: string, description: string, created: number, ttl: number, revoked?: number) =>
    create(TokenInfoSchema, {
      id,
      principalId,
      prefix,
      description,
      createdTime: ago(created),
      expiresTime: timestampFromMs(now - created + ttl),
      ...(revoked !== undefined ? { revokedTime: ago(revoked) } : {}),
    });
  const tokens = [
    token("tok_demo_1", "sa_ci-deployer", "fort_demo_hxqmvt", "GitHub Actions deploys", 30 * DAY, 90 * DAY),
    token("tok_demo_2", "sa_ci-deployer", "fort_demo_pzrkla", "old build runner", 38 * DAY, 90 * DAY, 10 * DAY),
    token("tok_demo_3", "sa_bootstrap-admin", "fort_demo_wjbnes", "bootstrap", 62 * DAY, DAY),
  ];
  return { principals, roles, bindings, tokens };
}
