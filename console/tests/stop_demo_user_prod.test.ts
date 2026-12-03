// @vitest-environment node
// Q1's limit: the `?demo-user=admin` switch and the demo seed live only in src/demo, so a
// production build carries neither. Builds with vite into a scratch directory and reads every file.
import { execFileSync } from "node:child_process";
import { mkdirSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

const CONSOLE = fileURLToPath(new URL("..", import.meta.url));
const OUT = join(CONSOLE, "node_modules", ".fort-test", `prod-${String(process.pid)}`);

const FORBIDDEN = ["demo-user", "__FORT_DEMO_SEED__", "refund-assistant", "Sara Haddad", "Dev Patel", "investigating refund loop", "warehouse.data.internal"];

function files(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name)) : [join(dir, e.name)]));
}

describe("stop_demo_user_not_in_production", () => {
  it("leaves the demo user switch and the seed out of a production build", { timeout: 240_000 }, () => {
    rmSync(OUT, { recursive: true, force: true });
    mkdirSync(OUT, { recursive: true });
    try {
      // At the lowest priority, so the build doesn't starve the suite's other tests.
      execFileSync(
        "nice",
        ["-n", "19", process.execPath, join(CONSOLE, "node_modules", "vite", "bin", "vite.js"), "build", "--mode", "production", "--outDir", OUT, "--emptyOutDir", "--logLevel", "error"],
        { cwd: CONSOLE, stdio: "pipe", timeout: 220_000 },
      );
      const built = files(OUT);
      expect(built.some((f) => f.endsWith(".js"))).toBe(true);
      for (const file of built) {
        const text = readFileSync(file, "utf8");
        for (const word of FORBIDDEN) expect(text.includes(word), `${word} in ${file}`).toBe(false);
      }
    } finally {
      rmSync(OUT, { recursive: true, force: true });
    }
  });
});
