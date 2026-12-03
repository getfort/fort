// The CLI commands the Tools page shows (owner decision D4) are exactly what
// crates/fort-cli/src/cmd/tool.rs accepts. They read the value from a file: the CLI's
// --from-stdin reads only a pipe (crates/fort-cli/src/cmd/secret.rs), never a terminal.
import { describe, expect, it } from "vitest";

import { ToolSecretKind } from "../../src/gen/fort/v1/tool_service_pb.js";
import { newSecretCommand, secretRmCommand, secretSetCommand, shellWord, toolLogsCommand } from "../../src/pages/tools/commands.js";

describe("tool commands", () => {
  it("match the CLI's spelling", () => {
    expect(secretSetCommand("platform-ops", "OPS_API_TOKEN", ToolSecretKind.OPAQUE)).toBe("fort tool secret set platform-ops/OPS_API_TOKEN --kind opaque --from-file OPS_API_TOKEN.txt");
    expect(secretSetCommand("platform-ops", "REGISTRY_ACME", ToolSecretKind.REGISTRY)).toBe("fort tool secret set platform-ops/REGISTRY_ACME --kind registry --from-file REGISTRY_ACME.txt");
    expect(newSecretCommand("billing")).toBe("fort tool secret set billing/NEW_SECRET_NAME --kind opaque --from-file NEW_SECRET_NAME.txt");
    expect(secretRmCommand("billing", "BILLING_DB_URL")).toBe("fort tool secret rm billing/BILLING_DB_URL");
    expect(toolLogsCommand("platform-ops", "ops")).toBe("fort tool logs platform-ops/ops --follow");
  });

  it("quote names that aren't plain words", () => {
    expect(shellWord("a b")).toBe("'a b'");
    expect(shellWord("$(rm -rf /)")).toBe("'$(rm -rf /)'");
    expect(shellWord("it's")).toBe("'it'\\''s'");
    expect(secretRmCommand("p", "x;y")).toBe("fort tool secret rm 'p/x;y'");
    expect(secretSetCommand("p", "a b", ToolSecretKind.OPAQUE)).toBe("fort tool secret set 'p/a b' --kind opaque --from-file 'a b.txt'");
  });
});
