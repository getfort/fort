// Tool servers (design/17 §2.4): every server with its state, one in detail with logs and restart
// for tools:manage, and the project's secrets as metadata with CLI commands (owner decision D4).
// Reads ListToolServers, GetToolServer, ListToolSecrets, and ListProjects for names.
import "../projects/layout.css";
import "./tools.css";

import { timestampMs } from "@bufbuild/protobuf/wkt";
import { useEffect, useState } from "react";

import { useClient } from "../../api/clients.js";
import { describe } from "../../api/errors.js";
import { useRpc } from "../../api/useRpc.js";
import { Card, type Column, Notice, Pill, Table } from "../../design/index.js";
import { type ToolServer, ToolServerState, ToolService } from "../../gen/fort/v1/tool_service_pb.js";
import { pageSize, usePagedList } from "../projects/listAll.js";
import { MoreRows } from "../projects/MoreRows.js";
import { canIn, nameOf, useProjects, useWhoAmI } from "../projects/names.js";
import { ProjectFilter } from "../projects/ProjectFilter.js";
import { useQuery } from "../projects/query.js";
import { ago, serverLook, useNow } from "../projects/state.js";
import { Detail } from "./Detail.js";
import { Secrets } from "./Secrets.js";

/** The Tools page; `?project=<id>` filters, `?server=<id>` selects one. */
export default function Page() {
  const [params, setParams] = useQuery();
  const project = params.get("project") ?? "";
  const selected = params.get("server") ?? "";
  const client = useClient(ToolService);
  const projects = useProjects();
  const me = useWhoAmI();
  const now = useNow(30_000);
  const [revision, setRevision] = useState(0);
  const servers = usePagedList(`servers:${project}`, async (token, signal) => {
    const res = await client.listToolServers({ project, pageSize, pageToken: token }, { signal });
    return { items: res.toolServers, next: res.nextPageToken };
  }, revision);
  const detail = useRpc(`server:${selected}:${String(revision)}`, (signal) =>
    selected === "" ? Promise.resolve(undefined) : client.getToolServer({ toolServerId: selected }, { signal }).then((r) => r.toolServer),
  );
  const shown = detail.data?.id === selected ? detail.data : undefined;
  // While the open server is changing state (a restart), read it again every few seconds.
  const changing = shown !== undefined && [ToolServerState.PENDING, ToolServerState.STARTING, ToolServerState.STOPPING].includes(shown.state);
  useEffect(() => {
    if (!changing) return;
    const t = setInterval(() => {
      setRevision((r) => r + 1);
    }, 2_000);
    return () => {
      clearInterval(t);
    };
  }, [changing]);
  const secretsProject = shown?.projectId ?? project;
  const name = (id: string) => nameOf(projects.rows, id);
  const set = setParams;
  const columns: Column<ToolServer>[] = [
    {
      key: "name",
      header: "Tool server",
      render: (s) => (
        <span className="fort-ptp-nowrap">
          <span className="fort-ptp-muted">{`${name(s.projectId)} / `}</span>
          <strong>{s.name}</strong>
        </span>
      ),
    },
    {
      key: "state",
      header: "State",
      render: (s) => {
        const look = serverLook(s.state);
        return (
          <Pill tone={look.tone} dot={look.dot}>
            {look.label}
          </Pill>
        );
      },
    },
    { key: "tools", header: "Tools", width: "narrow", render: (s) => s.tools.length },
    { key: "used", header: "Used by", render: (s) => (s.usedByAgents.length > 0 ? s.usedByAgents.join(", ") : "—") },
    { key: "since", header: "Since", render: (s) => <span className="fort-ptp-nowrap">{s.stateTime ? ago(timestampMs(s.stateTime), now) : "—"}</span> },
  ];
  return (
    <div className="fort-page">
      <header className="fort-ptp-head">
        <h1>Tools</h1>
        <p className="fort-ptp-muted">Tool servers run beside Fort; agents reach them only through Warden's relay.</p>
      </header>
      <div className="fort-ptp-columns">
        <div className="fort-ptp-stack">
          <Card flush>
            <div className="fort-ptp-toolbar fort-tools-toolbar">
              <ProjectFilter
                projects={projects}
                value={project}
                onChange={(id) => {
                  set({ project: id });
                }}
              />
            </div>
            {servers.error !== undefined && <Notice tone="error">{describe(servers.error)}</Notice>}
            <Table
              caption="Tool servers"
              columns={columns}
              rows={servers.rows ?? []}
              rowKey={(s) => s.id}
              onRowClick={(s) => {
                set({ project, server: s.id });
              }}
              empty={servers.rows === undefined ? "Loading…" : "No tool servers."}
            />
            <MoreRows list={servers} noun="tool servers" />
          </Card>
          {secretsProject !== "" ? (
            <Secrets key={secretsProject} projectId={secretsProject} project={name(secretsProject)} now={now} />
          ) : (
            <Card title="Tool secrets">
              <p className="fort-ptp-empty">Pick a project or a tool server to see its secrets.</p>
            </Card>
          )}
        </div>
        <div className="fort-ptp-stack">
          {detail.error !== undefined && <Notice tone="error">{describe(detail.error)}</Notice>}
          {shown !== undefined ? (
            <Detail
              key={shown.id}
              server={shown}
              project={name(shown.projectId)}
              canManage={canIn(me, "tools:manage", shown.projectId)}
              now={now}
              onChanged={() => {
                setRevision((r) => r + 1);
              }}
            />
          ) : (
            <Card>
              <p className="fort-ptp-empty">{selected === "" ? "Pick a tool server to see its tools, logs and state." : "Loading…"}</p>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
