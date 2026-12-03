import { timestampMs } from "@bufbuild/protobuf/wkt";
import type { ReactNode } from "react";

import { Card, MonoId } from "../../design/index.js";
import type { Agent } from "../../gen/fort/v1/agent_service_pb.js";
import { uptime } from "../agents/detail.js";
import { statePill } from "../agents/state.js";

const DAY = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const TIME = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZone: "UTC" });

/** `31 Oct 2026 · 08:02 UTC`. */
function when(ms: number): string {
  return `${DAY.format(ms)} · ${TIME.format(ms)} UTC`;
}

/** `sha256:9c1e…a4f2`: the digest's ends, the whole value for screen readers. */
function Digest({ value }: { readonly value: string }) {
  if (value.length <= 20) return <MonoId value={value} />;
  return (
    <span className="fort-mono">
      <span aria-hidden="true">{`${value.slice(0, 11)}…${value.slice(-4)}`}</span>
      <span className="visually-hidden">{value}</span>
    </span>
  );
}

function Chips({ items }: { readonly items: readonly string[] }) {
  if (items.length === 0) return <span className="fort-facts__none">none</span>;
  return <>{items.map((i) => <span key={i} className="fort-chip">{i}</span>)}</>;
}

/** The runtime's facts about the agent (agent.png). Text only (CON-010). */
export function Facts({ agent, now }: { readonly agent: Agent; readonly now: number }) {
  const pill = statePill(agent.state);
  const up = uptime(agent, now);
  const rows: [string, ReactNode][] = [
    [
      "State",
      <span className={`fort-facts__state fort-facts__state--${pill.tone}`}>
        <span className="fort-facts__dot" aria-hidden="true" />
        <strong>{pill.label}</strong>
        {up !== undefined && ` · ${up}`}
      </span>,
    ],
    ["Generation", agent.generation.toString()],
    ["Image", <Digest value={agent.imageDigest} />],
    ["Sandbox", agent.sandboxName !== "" ? <MonoId value={agent.sandboxName} /> : "none"],
    ["Created", agent.createdTime ? when(timestampMs(agent.createdTime)) : "—"],
    ["Restarts", String(agent.restartCount)],
    ["Providers", <Chips items={agent.providers} />],
    ["Tool servers", <Chips items={agent.toolServers} />],
    ["Binaries", agent.binaries.length > 0 ? <MonoId value={agent.binaries.join(", ")} /> : "any"],
    ["Bundle", agent.bundleHash !== "" ? <MonoId value={agent.bundleHash} prefix={12} /> : "—"],
    ["Policy version", String(agent.policyVersion)],
  ];
  return (
    <Card title="Facts" action={<span className="fort-facts__from">from the runtime</span>}>
      <dl className="fort-facts">
        {rows.map(([label, value]) => (
          <div key={label} className="fort-facts__row">
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
    </Card>
  );
}
