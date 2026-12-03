// One tool server (GetToolServer): its state, tools and users, and, with tools:manage, its live
// logs and a restart.
import { timestampMs } from "@bufbuild/protobuf/wkt";
import { useState } from "react";

import { Button, Card, CommandLine, MonoId, Pill } from "../../design/index.js";
import type { ToolServer } from "../../gen/fort/v1/tool_service_pb.js";
import { ago, serverLook } from "../projects/state.js";
import { toolLogsCommand } from "./commands.js";
import { Logs } from "./Logs.js";
import { Restart } from "./Restart.js";

/** Props of [`Detail`]. */
export interface DetailProps {
  readonly server: ToolServer;
  /** The project's name, or its id when the name is unknown. */
  readonly project: string;
  readonly canManage: boolean;
  readonly now: number;
  readonly onChanged: () => void;
}

/** The detail of one tool server. */
export function Detail({ server, project, canManage, now, onChanged }: DetailProps) {
  const [logs, setLogs] = useState(false);
  const [restart, setRestart] = useState(false);
  const look = serverLook(server.state);
  const label = `${project}/${server.name}`;
  return (
    <section aria-label={`Tool server ${label}`}>
      <Card title={server.name} subtitle={`tool server in ${project}`}>
        <dl className="fort-ptp-facts">
          <dt>State</dt>
          <dd>
            <Pill tone={look.tone} dot={look.dot}>
              {look.label}
            </Pill>
            {server.stateTime && <span className="fort-ptp-muted">{` ${ago(timestampMs(server.stateTime), now)}`}</span>}
            {server.stateReason !== "" && <div className="fort-ptp-muted">{server.stateReason}</div>}
          </dd>
          <dt>Relay path</dt>
          <dd className="fort-ptp-mono">{server.relayPath}</dd>
          <dt>Image</dt>
          <dd className="fort-ptp-mono">{server.imageDigest}</dd>
          <dt>Used by</dt>
          <dd>{server.usedByAgents.length > 0 ? server.usedByAgents.join(", ") : "no agent"}</dd>
        </dl>
        <div className="fort-ptp-section">
          <h3>{`Tools (${String(server.tools.length)})`}</h3>
          <ul className="fort-ptp-list">
            {server.tools.map((t) => (
              <li key={t.name} className="fort-tools-tool">
                <span className="fort-ptp-mono">{t.name}</span>
                <MonoId value={t.fingerprint} prefix={12} tone="chip" />
              </li>
            ))}
          </ul>
        </div>
        {canManage ? (
          <div className="fort-ptp-actions">
            <Button
              onClick={() => {
                setLogs((v) => !v);
              }}
            >
              {logs ? "Hide logs" : "Show logs"}
            </Button>
            <Button
              variant="danger"
              onClick={() => {
                setRestart(true);
              }}
            >
              Restart…
            </Button>
          </div>
        ) : (
          <p className="fort-ptp-small fort-ptp-muted">Logs and restart need tools:manage in this project.</p>
        )}
        {canManage && logs && <Logs serverId={server.id} name={label} />}
        <div className="fort-ptp-section">
          <span className="fort-ptp-small fort-ptp-muted">Follow the logs from a terminal</span>
          <CommandLine command={toolLogsCommand(project, server.name)} label={`follow ${label} logs`} />
        </div>
      </Card>
      {restart && (
        <Restart
          server={server}
          label={label}
          onClose={() => {
            setRestart(false);
          }}
          onDone={onChanged}
        />
      )}
    </section>
  );
}
