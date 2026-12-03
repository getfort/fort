// Separate ordinary live logs from finite confirmed failed-startup output (tools:manage).
import { useEffect, useRef, useState } from "react";

import { useClient } from "../../api/clients.js";
import { describe } from "../../api/errors.js";
import { Button, Notice } from "../../design/index.js";
import { ToolService } from "../../gen/fort/v1/tool_service_pb.js";
import { type LogMode, useToolLogStream } from "./logStream.js";

/** The log panel of one tool server. */
export function Logs({ serverId, name }: { readonly serverId: string; readonly name: string }) {
  const client = useClient(ToolService);
  const [mode, setMode] = useState<LogMode>("live");
  const logs = useToolLogStream(client, serverId, mode);
  const running = logs.status === "reading";
  const startup = mode === "startup";
  const view = useRef<HTMLDivElement>(null);
  const following = useRef(true);
  const onScroll = () => {
    const el = view.current;
    if (el !== null) following.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
  };
  useEffect(() => { following.current = true; }, [client, serverId, mode]);
  useEffect(() => {
    const el = view.current;
    if (el !== null && following.current) el.scrollTop = el.scrollHeight;
  }, [logs.lines]);

  const label = startup
    ? logs.status === "complete" ? "Captured output complete" : running ? "Reading captured output" : "Captured output stopped"
    : running ? "Streaming logs" : "Logs stopped";
  const empty = startup
    ? logs.status === "complete" ? "No output in the confirmed capture." : running ? "Reading captured startup output…" : logs.status === "cancelled" ? "Startup output cancelled." : "No startup output available."
    : running ? "Waiting for output…" : "No output.";
  return (
    <div className="fort-tools-logs">
      <div className="fort-tools-logs__bar">
        <label>
          Log source
          <select aria-label="Log source" value={mode} onChange={(event) => { setMode(event.target.value === "startup" ? "startup" : "live"); }}>
            <option value="live">Live logs</option>
            <option value="startup">Failed startup</option>
          </select>
        </label>
        <span className="fort-ptp-eyebrow">{label}</span>
        <Button size="sm" variant="ghost" onClick={running ? logs.stop : logs.restart}>
          {startup ? running ? "Cancel" : "Read again" : running ? "Stop" : "Resume"}
        </Button>
      </div>
      {logs.notice !== undefined && <Notice tone="error">{logs.notice}</Notice>}
      {logs.error !== undefined && <Notice tone="error">{describe(logs.error)}</Notice>}
      <div ref={view} className="fort-tools-logs__lines" role="log" aria-label={`${startup ? "Failed startup logs" : "Logs"} for ${name}`} onScroll={onScroll}>
        {logs.lines.length === 0 ? (
          <div className="fort-tools-logs__empty">{empty}</div>
        ) : (
          // Plain text only, including prefixes and server diagnostic headers (CON-010).
          logs.lines.map((line, i) => <div key={i}>{line === "" ? " " : line}</div>)
        )}
      </div>
    </div>
  );
}
