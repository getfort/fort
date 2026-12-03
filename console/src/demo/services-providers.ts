// The demo's ProviderService (card M22h; coordinator decision 1a on PR #181): list, get and
// delete. Delete is refused while an agent references the provider, as fortd does, and done once
// per request id. RegisterProvider and RotateProvider answer Unimplemented: the console never calls them.
import { create } from "@bufbuild/protobuf";
import { Code, type ConnectRouter, ConnectError } from "@connectrpc/connect";

import { ErrorDetailSchema } from "../gen/fort/v1/common_pb.js";
import { ProviderService } from "../gen/fort/v1/provider_service_pb.js";
import { demoProviders } from "./seed-providers.js";

/** Registers the demo ProviderService on `router`. */
export function registerProviders(router: ConnectRouter): void {
  const providers = demoProviders(Date.now());
  const deleted = new Set<string>();
  const inProject = (project: string, value: string) => project === value || project === `prj_${value}`;
  const find = (project: string, name: string) => providers.find((p) => inProject(p.project, project) && p.name === name);
  router.service(ProviderService, {
    listProviders: (req) => ({ providers: providers.filter((p) => req.project === "" || inProject(p.project, req.project)) }),
    getProvider: (req) => {
      const provider = find(req.project, req.name);
      if (provider === undefined) throw new ConnectError("provider not found", Code.NotFound);
      return { provider };
    },
    deleteProvider: (req) => {
      if (deleted.has(req.requestId)) return {};
      const provider = find(req.project, req.name);
      if (provider === undefined) throw new ConnectError("provider not found", Code.NotFound);
      if (provider.referencedBy.length > 0) {
        // As fortd does (PRV-009): FAILED_PRECONDITION with an ErrorDetail naming the agents.
        const message = `Provider ${provider.name} is used by ${provider.referencedBy.join(", ")} in the active policy, so it can't be deleted.`;
        throw new ConnectError(message, Code.FailedPrecondition, undefined, [{ desc: ErrorDetailSchema, value: create(ErrorDetailSchema, { message }) }]);
      }
      providers.splice(providers.indexOf(provider), 1);
      deleted.add(req.requestId);
      return {};
    },
  });
}
