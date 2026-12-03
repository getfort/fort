// The rotate and delete commands the Providers page shows match crates/fort-cli/src/cmd/provider.rs
// (and provider/params.rs `rotation`), one per credential mode; no secret is ever an argument.
import { create } from "@bufbuild/protobuf";
import { describe, expect, it } from "vitest";

import { CredentialMode, ProviderSchema } from "../../src/gen/fort/v1/provider_service_pb.js";
import { deleteCommand, rotation } from "../../src/pages/providers/commands.js";

const p = (mode: CredentialMode, name = "anthropic") => create(ProviderSchema, { name, mode });

describe("provider commands", () => {
  it.each([
    [CredentialMode.API_KEY, "fort provider rotate anthropic --project platform-ops --api-key-file key.txt"],
    [CredentialMode.AWS_ASSUME_ROLE, "fort provider rotate anthropic --project platform-ops"],
    [CredentialMode.AWS_ASSUME_ROLE_SOURCE_KEYS, "fort provider rotate anthropic --project platform-ops --source-keys-env"],
    [CredentialMode.AWS_STATIC_KEYS, "fort provider rotate anthropic --project platform-ops --static-keys"],
    [CredentialMode.GCP_SERVICE_ACCOUNT, "fort provider rotate anthropic --project platform-ops --service-account-key-file key.json"],
  ])("mode %s rotates with %s", (mode, command) => {
    expect(rotation(p(mode), "platform-ops").command).toBe(command);
  });

  it("has no command for a provider without a credential", () => {
    expect(rotation(p(CredentialMode.NONE), "data").command).toBeUndefined();
    expect(rotation(p(CredentialMode.UNSPECIFIED), "data").command).toBeUndefined();
  });

  it("deletes and quotes like the CLI", () => {
    expect(deleteCommand(p(CredentialMode.API_KEY, "local-llm"), "platform-ops")).toBe("fort provider delete local-llm --project platform-ops");
    expect(deleteCommand(p(CredentialMode.API_KEY, "x y"), "p")).toBe("fort provider delete 'x y' --project p");
  });
});
