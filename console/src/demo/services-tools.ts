// The demo's ToolService (card M22h; coordinator decision 1a on PR #181): servers, secret
// metadata, a restart that goes STARTING then READY, and logs that keep streaming while
// followed. PutToolSecret and DeleteToolSecret answer Unimplemented: the console never calls them.
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";
import { Code, type ConnectRouter, ConnectError } from "@connectrpc/connect";

import { ToolServerSchema, ToolServerState, ToolService } from "../gen/fort/v1/tool_service_pb.js";
import { demoLogLine, demoToolSecrets, demoToolServers } from "./seed-tools.js";

/** How long a demo restart takes to become READY. @internal (tests) */
export const DEMO_RESTART_MS = 4_000;
/** How often a followed demo log prints a line. @internal (tests) */
export const DEMO_LOG_EVERY_MS = 1_200;
const TAIL = 12;

/** Registers the demo ToolService on `router`. */
export function registerTools(router: ConnectRouter): void {
  const servers = new Map(demoToolServers(Date.now()).map((s) => [s.id, s]));
  const restarts = new Set<string>();
  const find = (id: string) => {
    const s = servers.get(id) ?? [...servers.values()].find((x) => `${x.projectId}/${x.name}` === id);
    if (s === undefined) throw new ConnectError("tool server not found", Code.NotFound);
    return s;
  };
  router.service(ToolService, {
    listToolServers: (req) => ({
      toolServers: [...servers.values()].filter((s) => req.project === "" || s.projectId === req.project || s.projectId === `prj_${req.project}`),
    }),
    getToolServer: (req) => ({ toolServer: find(req.toolServerId) }),
    listToolSecrets: (req) => ({ secrets: demoToolSecrets(req.project.startsWith("prj_") ? req.project : `prj_${req.project}`, Date.now()) }),
    restartTool: (req) => {
      const s = find(req.toolServerId);
      if (req.requestId === "" || !restarts.has(req.requestId)) {
        restarts.add(req.requestId);
        servers.set(s.id, create(ToolServerSchema, { ...s, state: ToolServerState.STARTING, stateReason: "restart requested", stateTime: timestampFromMs(Date.now()) }));
        setTimeout(() => {
          const now = servers.get(s.id);
          if (now?.state === ToolServerState.STARTING) servers.set(s.id, create(ToolServerSchema, { ...now, state: ToolServerState.READY, stateReason: "", stateTime: timestampFromMs(Date.now()) }));
        }, DEMO_RESTART_MS);
      }
      return { toolServer: servers.get(s.id) };
    },
    async *getToolLogs(req, ctx) {
      const s = find(req.toolServerId);
      const enc = new TextEncoder();
      const start = Date.now();
      const tail = Math.min(req.tailLines === 0 ? TAIL : req.tailLines, TAIL);
      for (let i = 0; i < tail; i++) {
        yield { part: { case: "chunk", value: enc.encode(`${demoLogLine(s.name, i, start - (tail - i) * 47_000)}\n`) } };
      }
      if (!req.follow || s.state === ToolServerState.FAILED) return;
      // Read through a call: the signal changes while the generator awaits.
      const aborted = () => ctx.signal.aborted;
      for (let n = tail; !aborted(); n++) {
        await new Promise<void>((resolve) => {
          const t = setTimeout(resolve, DEMO_LOG_EVERY_MS);
          ctx.signal.addEventListener("abort", () => { clearTimeout(t); resolve(); }, { once: true });
        });
        if (aborted()) return;
        yield { part: { case: "chunk", value: enc.encode(`${demoLogLine(s.name, n, Date.now())}\n`) } };
      }
    },
  });
}
