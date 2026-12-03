// The demo's fake fortd: the read RPCs of the shell and the §2.4 pages, answered from the seed.
// Writes are not faked here; page cards add theirs. Anything missing answers Unimplemented.
import { Code, ConnectError, type Transport } from "@connectrpc/connect";

import { fakeTransport } from "../api/fake.js";
import { AgentService } from "../gen/fort/v1/agent_service_pb.js";
import { IdentityService } from "../gen/fort/v1/identity_service_pb.js";
import { LedgerService } from "../gen/fort/v1/ledger_service_pb.js";
import { PolicyService } from "../gen/fort/v1/policy_service_pb.js";
import { ProjectService } from "../gen/fort/v1/project_service_pb.js";
import { SystemService } from "../gen/fort/v1/system_service_pb.js";
import type { DemoSeed } from "./seed.js";
import { mergeApprovalTrails } from "./seed-ledger.js";
import { accessDemoHandlers, accessPermissions } from "./services-access.js";
import { agentHandlers, DemoAgents, demoUser, policyAgentHandlers } from "./services-agents.js";
import { ledgerDemoHandlers } from "./services-ledger.js";
import { registerApprovals } from "./services-approvals.js";
import { policyDemoHandlers } from "./services-policy.js";
import { registerProviders } from "./services-providers.js";
import { systemDemoHandlers } from "./services-system.js";
import { registerTools } from "./services-tools.js";

const notFound = (what: string) => new ConnectError(`${what} not found`, Code.NotFound);

/** A transport serving `seed`. */
export function demoTransport(seed: DemoSeed): Transport {
  // The demo user is resolved once, so the shown controls and the handlers agree.
  const user = demoUser(seed);
  const agents = new DemoAgents(seed, user);
  // One source of agent-stream entries: M22d's, with the seed approvals' trails added.
  mergeApprovalTrails(seed, agents.ledgers, Date.now());
  const ledger = ledgerDemoHandlers(seed, agents.ledgers);
  return fakeTransport((router) => {
    router.service(SystemService, {
      health: () => seed.health,
      getStats: () => seed.stats,
      ...systemDemoHandlers(seed),
    });
    // M22i: the demo admin also holds the Access permissions; Sara's answer is unchanged.
    router.service(IdentityService, { whoAmI: () => ({ ...user, effectivePermissions: [...user.effectivePermissions, ...accessPermissions(user)] }), ...accessDemoHandlers(seed, user) });
    router.service(AgentService, agentHandlers(agents));
    registerApprovals(router, seed, user);
    router.service(ProjectService, {
      listProjects: () => ({ projects: [...seed.projects] }),
      getProject: (req) => {
        const project = seed.projects.find((p) => p.id === req.project || p.name === req.project);
        if (!project) throw notFound("project");
        return { project };
      },
    });
    registerTools(router);
    registerProviders(router);
    router.service(PolicyService, { ...policyDemoHandlers(seed), ...policyAgentHandlers(agents) });
    // Agent-scoped queries too: the handler reads M22d's ledgers and applies every filter.
    router.service(LedgerService, ledger);
  });
}
