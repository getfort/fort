import { timestampDate } from "@bufbuild/protobuf/wkt";
import type { ReactNode } from "react";

import { Card, type Column, Notice, Pill, Table } from "../../design/index.js";
import {
  ExtensionKind,
  type GetRuntimeInfoResponse,
  type HealthResponse,
  type RuntimeExtension,
  ServingStatus,
} from "../../gen/fort/v1/system_service_pb.js";

function Fact({ label, children }: { readonly label: string; readonly children: ReactNode }) {
  return (
    <div className="system-fact">
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

const STATUS: Record<ServingStatus, ["allow" | "ask" | "deny" | "neutral", string]> = {
  [ServingStatus.UNSPECIFIED]: ["neutral", "unknown"],
  [ServingStatus.STARTING]: ["ask", "starting"],
  [ServingStatus.SERVING]: ["allow", "serving"],
  [ServingStatus.SHUTTING_DOWN]: ["ask", "shutting down"],
};

const KIND: Record<ExtensionKind, string> = {
  [ExtensionKind.UNSPECIFIED]: "unknown",
  [ExtensionKind.GATEWAY_INTERCEPTOR]: "gateway interceptor",
  [ExtensionKind.SUPERVISOR_MIDDLEWARE]: "supervisor middleware",
  [ExtensionKind.OTHER]: "other",
};

const EXTENSIONS: readonly Column<RuntimeExtension>[] = [
  { key: "kind", header: "Kind", render: (e) => KIND[e.kind] },
  { key: "name", header: "Configured as", render: (e) => <span className="system-mono">{e.configuredName}</span> },
  {
    key: "impl",
    header: "Implementation",
    render: (e) => (
      <span className="system-mono">
        {e.implementationName} {e.implementationVersion}
      </span>
    ),
  },
  { key: "protocol", header: "Protocol", render: (e) => <span className="system-mono">v{e.protocolMajor}.{e.protocolMinor}</span> },
];

/** fortd's health (design/06 §2 `Health`). */
export function Health({ health }: { readonly health: HealthResponse | undefined }) {
  const [tone, label] = STATUS[health?.status ?? ServingStatus.UNSPECIFIED];
  return (
    <Card title="fortd">
      <dl className="system-facts">
        <Fact label="Status">{health ? <Pill tone={tone}>{label}</Pill> : "…"}</Fact>
        <Fact label="Version">
          <span className="system-mono">{health?.version ?? "…"}</span>
        </Fact>
        <Fact label="Boot id">
          <span className="system-mono">{health?.bootId ?? "…"}</span>
        </Fact>
      </dl>
    </Card>
  );
}

/** The runtime Fort governs: connection, extensions and drift (design/06 §2 `GetRuntimeInfo`, §3.9). */
export function Runtime({ info }: { readonly info: GetRuntimeInfoResponse | undefined }) {
  if (info === undefined) return <Card title="Runtime">Loading…</Card>;
  const contact = info.lastContactTime ? timestampDate(info.lastContactTime).toISOString().replace("T", " ").slice(0, 19) : "never";
  return (
    <Card
      title="Runtime"
      subtitle={`${info.runtime} ${info.gatewayVersion} · ${info.computeDriver}`}
      action={
        <span className="system-pills">
          <Pill tone={info.connected ? "allow" : "deny"}>{info.connected ? "connected" : "disconnected"}</Pill>
          <Pill tone={info.governed ? "allow" : "deny"}>{info.governed ? "governed" : "not governed"}</Pill>
        </span>
      }
      flush
    >
      {info.globalPolicyActive && (
        <Notice tone="error">Critical drift: a global policy is active on the gateway. Fort stops every agent until it is removed.</Notice>
      )}
      {info.missingExtensions.length > 0 && (
        <div className="system-missing">
          <span>Missing extensions:</span>
          {info.missingExtensions.map((m) => (
            <Pill key={m} tone="deny" mono>
              {m}
            </Pill>
          ))}
        </div>
      )}
      <dl className="system-facts system-facts--pad">
        <Fact label="Last contact">{contact} UTC</Fact>
        {info.lastError !== "" && <Fact label="Last error">{info.lastError}</Fact>}
      </dl>
      <Table columns={EXTENSIONS} rows={info.extensions} rowKey={(e) => `${String(e.kind)}:${e.configuredName}`} empty="No extensions reported." caption="Runtime extensions" />
    </Card>
  );
}
