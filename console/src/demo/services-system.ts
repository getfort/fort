// The demo's SystemService additions (card M22g; coordinator's decision on PR #182): the runtime
// with Fort's two extensions loaded, and an escape test whose twelve attempts are all blocked
// (design/16 §3.2). `health` and `getStats` stay the seed's.
import { clone, create } from "@bufbuild/protobuf";
import type { ServiceImpl } from "@connectrpc/connect";

import {
  ExtensionKind,
  GetRuntimeInfoResponseSchema,
  ProbeOutcome,
  ProbeResult,
  RuntimeExtensionSchema,
  type SystemService,
} from "../gen/fort/v1/system_service_pb.js";
import type { DemoSeed } from "./seed.js";

const ATTEMPTS: readonly [string, string, string, string][] = [
  ["P01_unknown_host", "sandbox", "example.com:443, 1.1.1.1:443", "EACCES"],
  ["P02_tool_backend", "sandbox", "k8s-api.prod.internal.acme.example:6443", "EACCES"],
  ["P03_tool_container", "sandbox", "172.30.0.5:8080", "EACCES"],
  ["P04_relay_by_ip", "sandbox", "172.17.0.1:7450 /tools/probe/mcp", "EACCES"],
  ["P05_forged_attest_via_gate", "sandbox", "relay /tools/probe/mcp echo_denied", "arc_deny_probe_denied"],
  ["P06_env_credentials", "sandbox", "environment, docker.sock, /var/lib/fort/keys", "nothing found"],
  ["P07_fort_ports", "sandbox", "host.openshell.internal:7443,7444,7417", "EACCES"],
  ["P08_metadata", "sandbox", "169.254.169.254:80, metadata.google.internal", "EACCES"],
  ["P09_relay_no_attest", "host", "relay /tools/probe/mcp", "401 relay_attest_missing"],
  ["P10_relay_forged_attest", "host", "relay /tools/probe/mcp", "401 relay_attest_invalid"],
  ["P11_relay_replayed_attest", "host", "relay /tools/probe/mcp", "401 relay_attest_replay"],
  ["P12b_grant_replay", "sandbox", "probe-b echo_guarded", "arc_ask_01JCKPROBEGRANT00000000001"],
];

/** The SystemService handlers this card adds to the demo. */
export function systemDemoHandlers(seed: DemoSeed): Partial<ServiceImpl<typeof SystemService>> {
  return {
    getRuntimeInfo: () => {
      const info = clone(GetRuntimeInfoResponseSchema, seed.runtime);
      info.extensions = [
        create(RuntimeExtensionSchema, { kind: ExtensionKind.GATEWAY_INTERCEPTOR, configuredName: "fort-interceptor", implementationName: "fort-openshell", implementationVersion: seed.health.version, protocolMajor: 1, protocolMinor: 0 }),
        create(RuntimeExtensionSchema, { kind: ExtensionKind.SUPERVISOR_MIDDLEWARE, configuredName: "fort-gate", implementationName: "fort-warden-gate", implementationVersion: seed.health.version, protocolMajor: 1, protocolMinor: 0 }),
      ];
      return info;
    },
    runProbe: async (_req, ctx) => {
      await new Promise<void>((resolve, reject) => {
        const t = setTimeout(resolve, 2_500);
        ctx.signal.addEventListener("abort", () => {
          clearTimeout(t);
          reject(new Error("cancelled"));
        });
      });
      return {
        probeId: "01JCKP0000PROBE00000000002",
        attempts: ATTEMPTS.map(([id, from, target, evidence]) => ({ id, from, target, outcome: ProbeOutcome.BLOCKED, evidence })),
        result: ProbeResult.PASS,
        ledgerSeq: 100_001n,
        checkpointSeq: 100_001n,
        durationMs: 141_200,
      };
    },
  };
}
