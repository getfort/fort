// contract: CON-001
// Only main.tsx and the demo itself may import src/demo/**, so no page can reach the demo's
// self-completing step-up (coordinator review of PR #177).
import { ESLint, Linter } from "eslint";
import tseslint from "typescript-eslint";
import { describe, expect, it } from "vitest";

import { demoImportRule } from "../eslint.config.js";

const linter = new Linter({ configType: "flat" });
const config: Linter.Config[] = [{ files: ["**/*.ts"], languageOptions: { parser: tseslint.parser }, rules: demoImportRule }];
const messages = (code: string) => linter.verify(code, config, "probe.ts").map((m) => m.message);

describe("demo imports", () => {
  it.each([
    'import { demoSeed } from "../../demo/seed.js";',
    'import { startDemo } from "../demo/index.js";',
    'export { demoTransport } from "./demo/services.js";',
  ])("rejects %s", (code) => {
    expect(messages(code).some((m) => m.includes("only main.tsx and src/demo/** may import the demo"))).toBe(true);
  });

  it("accepts other imports, including names that only contain the word", () => {
    expect(messages('import { a } from "../api/clients.js"; import { b } from "./demolition.js";')).toEqual([]);
  });

  it("the real config applies it to pages but not to main.tsx or the demo", async () => {
    const eslint = new ESLint({ cwd: process.cwd() }); // vitest runs in console/
    const rule = async (file: string) => ((await eslint.calculateConfigForFile(file)) as Linter.Config).rules?.["no-restricted-imports"];
    expect(await rule("src/pages/approvals/index.tsx")).toEqual([2, ...(demoImportRule["no-restricted-imports"] ?? []).slice(1)]);
    expect(await rule("src/shell/App.tsx")).toEqual([2, ...(demoImportRule["no-restricted-imports"] ?? []).slice(1)]);
    expect(await rule("src/main.tsx")).toBeUndefined();
    expect(await rule("src/demo/services.ts")).toBeUndefined();
  });
});
