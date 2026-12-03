import { lifetime, session as fixtureSession } from "../support/session_fortd.js";
// Renders one of the Projects, Tools or Providers pages over a fake fortd that logs every RPC by
// name, so a test can say exactly which calls a flow made (API-002).
import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { createRouterTransport, type ServiceImpl, type Transport } from "@connectrpc/connect";
import { render } from "@testing-library/react";
import type { ComponentType } from "react";
import { MemoryRouter, Route, Routes } from "react-router";

import { ClientsProvider } from "../../src/api/clients.js";
import { PrincipalKind } from "../../src/gen/fort/v1/common_pb.js";
import { IdentityService, type WhoAmIResponse, WhoAmIResponseSchema } from "../../src/gen/fort/v1/identity_service_pb.js";
import { type Project, ProjectSchema, ProjectService, ProjectState } from "../../src/gen/fort/v1/project_service_pb.js";
import {
  CredentialMode,
  type Provider,
  ProviderKind,
  ProviderSchema,
  ProviderService,
} from "../../src/gen/fort/v1/provider_service_pb.js";
import {
  type ToolSecretMeta,
  ToolSecretKind,
  ToolSecretMetaSchema,
  type ToolServer,
  ToolServerSchema,
  ToolServerState,
  ToolService,
} from "../../src/gen/fort/v1/tool_service_pb.js";

export const project = (name: string, init: MessageInitShape<typeof ProjectSchema> = {}): Project =>
  create(ProjectSchema, { id: `prj_${name}`, name, workspace: `fort-${name}`, state: ProjectState.READY, agentCount: 2, toolServerCount: 1, createdTime: timestampFromMs(Date.now() - 86_400_000), ...init });

export const toolServer = (name: string, init: MessageInitShape<typeof ToolServerSchema> = {}): ToolServer =>
  create(ToolServerSchema, {
    id: `ts_${name}`,
    projectId: "prj_ops",
    name,
    imageDigest: `sha256:${"ab".repeat(32)}`,
    state: ToolServerState.READY,
    relayPath: `/tools/${name}/mcp`,
    tools: [{ name: "restart_deployment", fingerprint: "c0ffee".repeat(10) }],
    usedByAgents: ["sre-agent"],
    stateTime: timestampFromMs(Date.now() - 3_600_000),
    ...init,
  });

export const secret = (name: string, init: MessageInitShape<typeof ToolSecretMetaSchema> = {}): ToolSecretMeta =>
  create(ToolSecretMetaSchema, { projectId: "prj_ops", name, kind: ToolSecretKind.OPAQUE, version: 3, createdBy: { display: "Dana Ito" }, updatedTime: timestampFromMs(Date.now() - 7_200_000), ...init } as MessageInitShape<typeof ToolSecretMetaSchema>);

export const provider = (name: string, init: MessageInitShape<typeof ProviderSchema> = {}): Provider =>
  create(ProviderSchema, {
    id: `prv_${name}`,
    project: "prj_ops",
    name,
    kind: ProviderKind.ANTHROPIC,
    mode: CredentialMode.API_KEY,
    params: {},
    credentialEnv: ["ANTHROPIC_API_KEY"],
    status: "ready",
    referencedBy: ["ops/sre-agent"],
    createdAt: timestampFromMs(Date.now() - 86_400_000),
    createdBy: "Dana Ito",
    ...init,
  });

/** A caller with `tools:manage` and `providers:manage` on `prj_ops`. */
export function whoAmI(scope = "project:prj_ops"): WhoAmIResponse {
  return create(WhoAmIResponseSchema, {
    principal: { id: "usr_test", kind: PrincipalKind.USER, display: "Test Person" },
    effectivePermissions: [
      { permission: "tools:manage", scope },
      { permission: "providers:manage", scope },
    ],
  });
}

/** Handlers a test may override; the rest serve these fixtures. */
export interface Fixture {
  readonly projects?: readonly Project[];
  readonly servers?: readonly ToolServer[];
  readonly secrets?: readonly ToolSecretMeta[];
  readonly providers?: readonly Provider[];
  readonly me?: WhoAmIResponse;
  readonly tools?: Partial<ServiceImpl<typeof ToolService>>;
  readonly providerImpl?: Partial<ServiceImpl<typeof ProviderService>>;
  readonly projectImpl?: Partial<ServiceImpl<typeof ProjectService>>;
}

/** A fake fortd over the three services and `WhoAmI`, logging every call's method name. */
export function fakeFortd(f: Fixture = {}): { readonly transport: Transport; readonly calls: string[] } {
  const calls: string[] = [];
  const projects = f.projects ?? [project("ops")];
  const servers = f.servers ?? [toolServer("ops")];
  const providers = f.providers ?? [provider("anthropic")];
  const transport = createRouterTransport(
    (router) => {
      router.service(IdentityService, { whoAmI: () => f.me ?? whoAmI() });
      router.service(ProjectService, {
        listProjects: () => ({ projects: [...projects] }),
        getProject: (req) => ({ project: projects.find((p) => p.name === req.project || p.id === req.project) }),
        ...f.projectImpl,
      });
      router.service(ToolService, {
        listToolServers: (req) => ({ toolServers: servers.filter((s) => req.project === "" || s.projectId === req.project) }),
        getToolServer: (req) => ({ toolServer: servers.find((s) => s.id === req.toolServerId) }),
        listToolSecrets: () => ({ secrets: [...(f.secrets ?? [secret("OPS_API_TOKEN")])] }),
        ...f.tools,
      });
      router.service(ProviderService, {
        listProviders: (req) => ({ providers: providers.filter((p) => req.project === "" || p.project === req.project) }),
        getProvider: (req) => ({ provider: providers.find((p) => p.project === req.project && p.name === req.name) }),
        ...f.providerImpl,
      });
    },
    { transport: { interceptors: [(next) => (req) => { calls.push(req.method.name); return next(req); }] } },
  );
  return { transport, calls };
}

/** Renders `Page` at `path` (with its query) under `route`. */
export function renderAt(route: string, path: string, Page: ComponentType, transport: Transport) {
  const session = { ...fixtureSession(), principalDisplay: "Test Person", expiresAtMs: 0, idleExpiresAtMs: 0, csrfToken: "c", environmentName: "test" };
  return render(
    <ClientsProvider transport={transport} session={session} lifetime={lifetime(session)}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path={route} element={<Page />} />
        </Routes>
      </MemoryRouter>
    </ClientsProvider>,
  );
}
