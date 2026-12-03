// A small fake fortd for M22i's Access page tests: the shell's reads, projects, and an
// IdentityService whose lists come from the test and whose methods each test can override.
import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { Code, ConnectError, type ServiceImpl, type Transport } from "@connectrpc/connect";
import { fireEvent, screen, within } from "@testing-library/react";

import { fakeTransport } from "../../src/api/fake.js";
import { ApprovalService } from "../../src/gen/fort/v1/approval_service_pb.js";
import { ErrorDetailSchema, PrincipalKind } from "../../src/gen/fort/v1/common_pb.js";
import {
  IdentityService,
  type PrincipalSchema,
  type RoleBindingSchema,
  type RoleSchema,
  type TokenInfoSchema,
} from "../../src/gen/fort/v1/identity_service_pb.js";
import { type ProjectSchema, ProjectService } from "../../src/gen/fort/v1/project_service_pb.js";
import { SystemService } from "../../src/gen/fort/v1/system_service_pb.js";

export { renderAt } from "./stop_fixtures.js";

/** What a test can set. */
export interface AccessFort {
  /** Global permissions of the signed-in person. */
  readonly permissions?: readonly string[];
  readonly principals?: readonly MessageInitShape<typeof PrincipalSchema>[];
  readonly roles?: readonly MessageInitShape<typeof RoleSchema>[];
  readonly bindings?: readonly MessageInitShape<typeof RoleBindingSchema>[];
  readonly tokens?: readonly MessageInitShape<typeof TokenInfoSchema>[];
  readonly projects?: readonly MessageInitShape<typeof ProjectSchema>[];
  /** ListProjects refuses, as it does without projects:read. */
  readonly projectsDenied?: boolean;
  readonly identity?: Partial<ServiceImpl<typeof IdentityService>>;
}

const ALL = ["identities:read", "identities:manage", "roles:manage"] as const;

const PRINCIPALS = [
  { id: "usr_ada", kind: PrincipalKind.USER, display: "Ada Stone", oidcIssuer: "corp", oidcSubject: "ada@corp.test" },
  { id: "usr_ben", kind: PrincipalKind.USER, display: "Ben Ito", oidcIssuer: "corp", oidcSubject: "ben@corp.test" },
  { id: "sa_deployer", kind: PrincipalKind.SERVICE_ACCOUNT, name: "deployer", display: "Deployer" },
];

/** A refusal with an ErrorDetail, as fortd sends it. */
export function refusal(code: Code, detail: Parameters<typeof create<typeof ErrorDetailSchema>>[1]): ConnectError {
  return new ConnectError("refused", code, undefined, [{ desc: ErrorDetailSchema, value: create(ErrorDetailSchema, detail) }]);
}

/** The fake transport. */
export function accessFort(o: AccessFort = {}): Transport {
  return fakeTransport((router) => {
    router.service(SystemService, { health: () => ({ version: "0.1.0" }), getRuntimeInfo: () => ({ connected: true, governed: true }) });
    router.service(ApprovalService, { listApprovals: () => ({ approvals: [] }) });
    router.service(ProjectService, {
      listProjects: () => {
        if (o.projectsDenied === true) throw new ConnectError("missing projects:read", Code.PermissionDenied);
        return { projects: [...(o.projects ?? [{ id: "prj_ops", name: "ops" }])] };
      },
    });
    router.service(IdentityService, {
      whoAmI: () => ({
        principal: { id: "usr_ada", display: "Ada Stone", oidcSubject: "ada@corp.test" },
        bindings: [{ id: "rb_1", role: "admin", scope: "global" }],
        effectivePermissions: (o.permissions ?? ALL).map((permission) => ({ permission, scope: "global" })),
      }),
      listPrincipals: () => ({ principals: [...(o.principals ?? PRINCIPALS)] }),
      listRoles: () => ({
        roles: [...(o.roles ?? [
          { name: "admin", builtin: true, permissions: ["system:admin"], description: "Everything" },
          { name: "triage", permissions: ["agents:read", "approvals:decide"], description: "Triage" },
        ])],
      }),
      listRoleBindings: () => ({
        bindings: [...(o.bindings ?? [{ id: "rb_1", role: "admin", scope: "global", subject: { kind: { case: "userId", value: "usr_ada" } } }])],
      }),
      listTokens: (req) => ({ tokens: (o.tokens ?? [{ id: "tok_1", principalId: "sa_deployer", prefix: "fort_demo_abcdef", description: "ci" }]).filter((t) => t.principalId === req.principalId) }),
      ...o.identity,
    });
  });
}

/** Opens a tab of the Access page. */
export async function openTab(name: string): Promise<void> {
  fireEvent.click(await screen.findByRole("tab", { name }));
}

/** Expands a service account's tokens. */
export async function expandAccount(name: string): Promise<void> {
  const toggle = await screen.findByRole("button", { name: new RegExp(`^${name}.*show tokens`) });
  fireEvent.click(toggle);
}

/** The open dialog called `name`. */
export async function dialog(name: string | RegExp) {
  const d = await screen.findByRole("dialog", { name });
  return within(d);
}
