import { useMatches } from "react-router";

import { useClient, useSession } from "../api/clients.js";
import { useRpc } from "../api/useRpc.js";
import { Breadcrumbs, type Crumb, Pill, type Tone } from "../design/index.js";
import { type GetRuntimeInfoResponse, SystemService } from "../gen/fort/v1/system_service_pb.js";
import type { ScreenRoute } from "./routes.js";
import { StopButton } from "./stop/StopButton.js";

/** The runtime pill's tone and text (design/17 §2.6, overview.png).
 * @public (unit-tested) */
export function runtimePill(info: GetRuntimeInfoResponse | undefined, failed: boolean): { tone: Tone; text: string } {
  if (failed) return { tone: "deny", text: "Runtime status unavailable" };
  if (info === undefined) return { tone: "neutral", text: "Runtime…" };
  const detail = [info.gatewayVersion !== "" ? `OpenShell v${info.gatewayVersion}` : "", info.computeDriver].filter(Boolean).join(" · ");
  if (!info.connected) return { tone: "deny", text: "Runtime disconnected" };
  if (!info.governed) return { tone: "ask", text: `Runtime connected · NOT governed${detail ? ` · ${detail}` : ""}` };
  return { tone: "allow", text: `Runtime connected · governed${detail ? ` · ${detail}` : ""}` };
}

/** Breadcrumbs, the runtime pill and the stop button. */
export function TopBar() {
  const session = useSession();
  const system = useClient(SystemService);
  const runtime = useRpc("runtime", (signal) => system.getRuntimeInfo({}, { signal }));
  const matches = useMatches();
  const match = matches[matches.length - 1];
  const route = match?.handle as ScreenRoute | undefined;
  const crumbs: Crumb[] = [
    { label: session.environmentName, to: "/" },
    ...(route ? route.crumbs(match?.params ?? {}) : [{ label: "Not found" }]),
  ];
  const pill = runtimePill(runtime.data, runtime.error !== undefined);
  return (
    <header className="fort-topbar">
      <Breadcrumbs items={crumbs} />
      <div className="fort-topbar__right">
        <Pill tone={pill.tone}>{pill.text}</Pill>
        <span className="fort-topbar__sep" aria-hidden="true" />
        <StopButton />
      </div>
    </header>
  );
}
