// The demo's tools and providers (coordinator decision 1a on PR #181): a restart becomes READY,
// followed logs keep coming, a referenced provider can't be deleted but the unused one can, and
// no seed string looks like a real secret (owner decision D4).
import { readFileSync } from "node:fs";

import { durationFromMs } from "@bufbuild/protobuf/wkt";
import { Code, createClient } from "@connectrpc/connect";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { demoSeed } from "../src/demo/seed.js";
import { demoTransport } from "../src/demo/services.js";
import { DEMO_LOG_EVERY_MS, DEMO_RESTART_MS } from "../src/demo/services-tools.js";
import { IdentityService } from "../src/gen/fort/v1/identity_service_pb.js";
import { ProviderService } from "../src/gen/fort/v1/provider_service_pb.js";
import { ToolServerState, ToolService } from "../src/gen/fort/v1/tool_service_pb.js";

beforeEach(() => {
  vi.useFakeTimers({ now: Date.parse("2026-11-03T12:06:00Z") });
});
afterEach(() => {
  vi.useRealTimers();
});

const clients = () => {
  const t = demoTransport(demoSeed(new Date()));
  return { tools: createClient(ToolService, t), providers: createClient(ProviderService, t), identity: createClient(IdentityService, t) };
};

describe("demo tools and providers", () => {
  it("lists the five servers of the demo policy and restarts one", async () => {
    const { tools } = clients();
    const all = (await tools.listToolServers({})).toolServers;
    expect(all.map((s) => s.name).sort()).toEqual(["billing-db", "k8s", "ops", "warehouse", "zendesk"]);
    const ops = all.find((s) => s.name === "ops");
    if (ops === undefined) throw new Error("ops missing");
    expect((await tools.restartTool({ toolServerId: ops.id, requestId: "r1" })).toolServer?.state).toBe(ToolServerState.STARTING);
    await vi.advanceTimersByTimeAsync(DEMO_RESTART_MS);
    expect((await tools.getToolServer({ toolServerId: ops.id })).toolServer?.state).toBe(ToolServerState.READY);
  });

  it("streams followed logs until cancelled", async () => {
    const { tools } = clients();
    const abort = new AbortController();
    const lines: string[] = [];
    const reading = (async () => {
      for await (const res of tools.getToolLogs({ toolServerId: "ts_platform-ops_ops", follow: true, since: durationFromMs(60_000) }, { signal: abort.signal })) {
        if (res.part.case === "chunk") lines.push(new TextDecoder().decode(res.part.value));
      }
    })().catch(() => undefined);
    await vi.advanceTimersByTimeAsync(10);
    const tail = lines.length;
    await vi.advanceTimersByTimeAsync(DEMO_LOG_EVERY_MS * 3);
    expect(lines.length).toBe(tail + 3);
    abort.abort();
    await reading;
  });

  it("refuses to delete a referenced provider and deletes the unused one", async () => {
    const { providers } = clients();
    await expect(providers.deleteProvider({ project: "prj_platform-ops", name: "anthropic", requestId: "d1" })).rejects.toMatchObject({ code: Code.FailedPrecondition });
    await providers.deleteProvider({ project: "prj_platform-ops", name: "local-llm", requestId: "d2" });
    const left = (await providers.listProviders({ project: "prj_platform-ops" })).providers.map((p) => p.name);
    expect(left).toEqual(["anthropic", "openai"]);
  });

  it("gives the demo user tools:manage and providers:manage in platform-ops only", async () => {
    const { identity } = clients();
    const perms = (await identity.whoAmI({})).effectivePermissions.filter((p) => p.permission.endsWith(":manage"));
    expect(perms.map((p) => `${p.permission}@${p.scope}`).sort()).toEqual(["providers:manage@project:prj_platform-ops", "tools:manage@project:prj_platform-ops"]);
  });

  it("no demo file holds anything shaped like a real secret", () => {
    for (const file of ["seed-tools.ts", "services-tools.ts", "seed-providers.ts", "services-providers.ts"]) {
      const src = readFileSync(`src/demo/${file}`, "utf8"); // vitest runs in console/
      expect(src, file).not.toMatch(/sk-[A-Za-z0-9]|AKIA[0-9A-Z]{8}|-----BEGIN|xox[bp]-|ghp_[A-Za-z0-9]/);
    }
  });
});
