import type { ReactNode } from "react";

import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { Card, Icon, MonoId, Notice } from "../../design/index.js";
import type { Agent } from "../../gen/fort/v1/agent_service_pb.js";
import {
  type AgentCard as Card_,
  type CardEgress,
  type CardOutcomeLine,
  CardOutcome,
  PolicyService,
  ToolSummary,
} from "../../gen/fort/v1/policy_service_pb.js";
import { useRefreshKey } from "../overview/countdown.js";

interface Line {
  readonly key: string;
  readonly text: string;
  readonly chip: string;
  readonly sub?: string;
  /** An ask line's own approval expiry, in minutes. */
  readonly expiryMin?: number;
}

interface Sections {
  readonly always: Line[];
  readonly approval: Line[];
  readonly never: Line[];
  readonly expiries: Set<number>;
}

/** `get_logs` → `Get logs`. */
function humanize(tool: string): string {
  const text = tool.replace(/[_-]+/g, " ").trim();
  return text.charAt(0).toUpperCase() + text.slice(1);
}

const phrase = (line: CardOutcomeLine) => line.conditions.map((c) => [c.path, c.phrase].filter(Boolean).join(" ")).join(" and ");

function conditions(line: CardOutcomeLine): string | undefined {
  return line.conditions.length === 0 ? undefined : `when ${phrase(line)}`;
}

/** Sorts every tool line of the card into the four sections of agent.png. */
function sections(card: Card_): Sections {
  const out: Sections = { always: [], approval: [], never: [], expiries: new Set() };
  const add = (outcome: CardOutcome, line: Line) => {
    if (outcome === CardOutcome.ALLOW) out.always.push(line);
    else if (outcome === CardOutcome.ASK) out.approval.push(line);
    else out.never.push(line);
  };
  for (const server of card.servers) {
    for (const tool of server.tools) {
      const chip = `${server.server}/${tool.tool}`;
      const name = humanize(tool.tool);
      for (const [i, line] of tool.lines.entries()) {
        const expiryMin = line.ask?.expiry ? Math.round(Number(line.ask.expiry.seconds) / 60) : undefined;
        if (expiryMin !== undefined) out.expiries.add(expiryMin);
        // Lines are in precedence order (POL-008): an allow is limited by every earlier deny or ask,
        // an ask by every earlier deny.
        const limits = line.outcome === CardOutcome.ALLOW ? [CardOutcome.DENY, CardOutcome.ASK] : line.outcome === CardOutcome.ASK ? [CardOutcome.DENY] : [];
        const before = tool.lines.slice(0, i).filter((l) => limits.includes(l.outcome));
        const except = before.length > 0 ? `except when ${before.map((l) => phrase(l) || "always").join(" or ")}` : undefined;
        const own = conditions(line) ?? (line.outcome === CardOutcome.DENY && line.reason !== "" ? line.reason.replace(/_/g, " ") : undefined);
        const sub = [own, except].filter((x) => x !== undefined).join("; ") || undefined;
        const text = line.ask?.summary ? line.ask.summary : name;
        add(line.outcome, { key: `${chip}#${i}`, text, chip, ...(sub !== undefined ? { sub } : {}), ...(expiryMin !== undefined ? { expiryMin } : {}) });
      }
      if (tool.lines.length === 0) {
        const outcome = tool.summary === ToolSummary.ALWAYS_ALLOWED ? CardOutcome.ALLOW : tool.summary === ToolSummary.ALWAYS_NEEDS_APPROVAL ? CardOutcome.ASK : CardOutcome.DENY;
        add(outcome, { key: chip, text: name, chip });
      }
    }
  }
  return out;
}

const ACCESS: Record<string, string> = { "read-only": "read-only", "read-write": "read and write", full: "full access", rules: "only these requests" };

function Egress({ egress }: { readonly egress: CardEgress }) {
  const target = `${egress.host}${egress.ports.length > 0 ? `:${egress.ports.join(",")}` : ""}`;
  const details = [
    egress.allowedIps.length > 0 ? `IPs ${egress.allowedIps.join(", ")}` : "",
    egress.binaries.length > 0 ? `only from ${egress.binaries.join(", ")}` : "",
  ].filter(Boolean);
  return (
    <li>
      <span className="fort-chip">{target}</span>
      {egress.access !== "" && ` ${ACCESS[egress.access] ?? egress.access}`}
      {egress.rules.length > 0 && (
        <ul className="fort-cando__rules">
          {egress.rules.map((r, i) => <li key={`${String(i)}-${r}`} className="fort-mono">{r}</li>)}
        </ul>
      )}
      {details.length > 0 && <div className="fort-cando__sub">{details.join(" · ")}</div>}
    </li>
  );
}

function Section({ tone, title, children }: { readonly tone: "allow" | "ask" | "deny" | "connect"; readonly title: string; readonly children: ReactNode }) {
  return (
    <section className={`fort-cando__section fort-cando__section--${tone}`}>
      <h3 className="fort-cando__title">
        <span className="fort-cando__dot" aria-hidden="true" />
        {title}
      </h3>
      {children}
    </section>
  );
}

/** `expiry`: show each line's own approval expiry (they differ). */
function Lines({ lines, empty, expiry = false }: { readonly lines: readonly Line[]; readonly empty: string; readonly expiry?: boolean }) {
  if (lines.length === 0) return <p className="fort-cando__none">{empty}</p>;
  return (
    <ul className="fort-cando__list">
      {lines.map((l) => (
        <li key={l.key}>
          {l.text} <span className="fort-chip">{l.chip}</span>
          {(l.sub !== undefined || (expiry && l.expiryMin !== undefined)) && (
            <div className="fort-cando__sub">
              {[l.sub, expiry && l.expiryMin !== undefined ? `approval expires after ${l.expiryMin} min` : undefined].filter((x) => x !== undefined).join(" · ")}
            </div>
          )}
        </li>
      ))}
    </ul>
  );
}

/** "What <agent> can do" (design/16 §2.1, agent.png), from `ExplainAgent`'s card. Every string
 *  is policy text, rendered as text only (CON-010). */
export function AgentCard({ agent }: { readonly agent: Agent }) {
  const policy = useClient(PolicyService);
  // Read again when the agent's bundle or policy version changes, and when the active bundle does:
  // a rules-only apply changes neither of the agent's (ENF-023). The active bundle is polled every
  // 15 s. Until the new card arrives, the previous one stays on screen marked as out of date.
  const tick = useRefreshKey("");
  const bundle = useRpc(`active-bundle:${tick}`, (signal) => policy.getActiveBundle({}, { signal }));
  const active = bundle.data?.bundleHash ?? (bundle.error ? "none" : undefined);
  // GetActiveBundle needs global policy:read; without it the card is simply read every 60 s.
  const slow = useRefreshKey("", 60_000);
  const key = `explain:${agent.id}:${agent.bundleHash}:${String(agent.policyVersion)}:${active ?? ""}:${active === "none" ? slow : ""}`;
  const res = useRpc(key, async (signal) => {
    if (active === undefined) return new Promise<never>(() => undefined); // wait for the active bundle
    return { key, res: await policy.explainAgent({ agentId: agent.id }, { signal }) };
  });
  const card = res.data?.res.card;
  const stale = res.data !== undefined && res.data.key !== key;
  const s = card ? sections(card) : undefined;
  const servers = card?.servers.map((x) => x.server) ?? [];
  return (
    <Card
      title={`What ${agent.name} can do`}
      subtitle="Generated from the applied policy"
      action={card && <span className="fort-cando__bundle">bundle <MonoId value={card.bundleHash} prefix={12} />{` · policy v${agent.policyVersion}`}</span>}
      flush
    >
      {res.error && <Notice tone="error">{res.error.message}</Notice>}
      {stale && <Notice tone="info">Updating to the new policy… The card below is from the previous one.</Notice>}
      {!card && !res.error && <p className="fort-cando__none fort-cando__loading">Loading the agent card…</p>}
      {card && s && (
        <div className="fort-cando">
          <Section tone="allow" title="Can always">
            <Lines lines={s.always} empty="Nothing without approval." />
          </Section>
          <Section tone="ask" title="Needs approval">
            <Lines lines={s.approval} empty="Nothing needs approval." expiry={s.expiries.size > 1} />
            {s.expiries.size === 1 && (
              <span className="fort-cando__expiry">
                <Icon name="clock" />
                {`Approval expires after ${[...s.expiries].join("")} min.`}
              </span>
            )}
          </Section>
          <Section tone="deny" title="Never">
            <Lines lines={s.never} empty="Every other tool call is denied." />
          </Section>
          <Section tone="connect" title="Can connect to">
            <ul className="fort-cando__list">
              {card.providers.map((p) => (
                <li key={`p-${p}`}><span className="fort-chip">{p}</span> (model provider)</li>
              ))}
              {servers.length > 0 && (
                <li>
                  {`The ${servers.join(", ")} tool ${servers.length === 1 ? "server" : "servers"}`}
                  <div className="fort-cando__sub">through Warden</div>
                </li>
              )}
              {card.egress.map((e) => <Egress key={`e-${e.name}`} egress={e} />)}
            </ul>
            {card.tcpEgress.length > 0 && (
              <>
                <div className="fort-cando__warn">Opaque TCP connections (not inspected by Fort)</div>
                <ul className="fort-cando__list">
                  {card.tcpEgress.map((e) => <Egress key={`t-${e.name}`} egress={e} />)}
                </ul>
              </>
            )}
            {card.egress.length === 0 && card.tcpEgress.length === 0 && <p className="fort-cando__nothing">Nothing else.</p>}
          </Section>
        </div>
      )}
    </Card>
  );
}
