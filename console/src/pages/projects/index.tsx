// Projects (design/17 §2.4): every project, and one in detail. Reads ListProjects and GetProject.
import "./layout.css";

import { timestampMs } from "@bufbuild/protobuf/wkt";
import { Link } from "react-router";

import { useClient } from "../../api/clients.js";
import { describe } from "../../api/errors.js";
import { useRpc } from "../../api/useRpc.js";
import { Card, type Column, MonoId, Notice, Pill, Table } from "../../design/index.js";
import { type Project, ProjectService } from "../../gen/fort/v1/project_service_pb.js";
import { useProjects } from "./names.js";
import { MoreRows } from "./MoreRows.js";
import { useQuery } from "./query.js";
import { ago, projectLook, useNow } from "./state.js";

function Detail({ project, now }: { readonly project: Project; readonly now: number }) {
  const look = projectLook(project.state);
  return (
    <section aria-label={`Project ${project.name}`}>
      <Card title={project.name} subtitle="project">
        <dl className="fort-ptp-facts">
          <dt>Id</dt>
          <dd>
            <MonoId value={project.id} />
          </dd>
          <dt>State</dt>
          <dd>
            <Pill tone={look.tone} dot={look.dot}>
              {look.label}
            </Pill>
            {project.stateReason !== "" && <span className="fort-ptp-muted"> {project.stateReason}</span>}
          </dd>
          <dt>Workspace</dt>
          <dd className="fort-ptp-mono">{project.workspace}</dd>
          <dt>Agents</dt>
          <dd>{project.agentCount}</dd>
          <dt>Tool servers</dt>
          <dd>{project.toolServerCount}</dd>
          {project.createdTime && (
            <>
              <dt>Created</dt>
              <dd>{ago(timestampMs(project.createdTime), now)}</dd>
            </>
          )}
        </dl>
        <div className="fort-ptp-links">
          <Link to={`/tools?project=${encodeURIComponent(project.id)}`}>Tool servers and secrets</Link>
          <Link to={`/providers?project=${encodeURIComponent(project.id)}`}>Providers</Link>
          <Link to="/agents">Agents</Link>
        </div>
      </Card>
    </section>
  );
}

/** The Projects page; `?project=<name>` selects one. */
export default function Page() {
  const [params, setParams] = useQuery();
  const selected = params.get("project") ?? "";
  const client = useClient(ProjectService);
  const projects = useProjects();
  const now = useNow(30_000);
  const detail = useRpc(`project:${selected}`, (signal) =>
    selected === "" ? Promise.resolve(undefined) : client.getProject({ project: selected }, { signal }).then((r) => r.project),
  );
  const columns: Column<Project>[] = [
    { key: "name", header: "Project", render: (p) => <strong className="fort-ptp-nowrap">{p.name}</strong> },
    {
      key: "state",
      header: "State",
      render: (p) => {
        const look = projectLook(p.state);
        return (
          <Pill tone={look.tone} dot={look.dot}>
            {look.label}
          </Pill>
        );
      },
    },
    { key: "agents", header: "Agents", width: "narrow", render: (p) => p.agentCount },
    { key: "tools", header: "Tool servers", width: "narrow", render: (p) => p.toolServerCount },
    { key: "workspace", header: "Workspace", render: (p) => <span className="fort-ptp-mono fort-ptp-nowrap">{p.workspace}</span> },
  ];
  // The created column only when fortd reports the time.
  if ((projects.rows ?? []).some((p) => p.createdTime !== undefined)) {
    columns.push({ key: "created", header: "Created", render: (p) => (p.createdTime ? ago(timestampMs(p.createdTime), now) : "—") });
  }
  const shown = detail.data !== undefined && (detail.data.name === selected || detail.data.id === selected) ? detail.data : undefined;
  return (
    <div className="fort-page">
      <header className="fort-ptp-head">
        <h1>Projects</h1>
        <p className="fort-ptp-muted">Each project is an OpenShell workspace with its own agents, tool servers and providers.</p>
      </header>
      <div className="fort-ptp-columns">
        <Card flush>
          {projects.error !== undefined && <Notice tone="error">{describe(projects.error)}</Notice>}
          <Table
            caption="Projects"
            columns={columns}
            rows={projects.rows ?? []}
            rowKey={(p) => p.id}
            onRowClick={(p) => {
              setParams({ project: p.name });
            }}
            empty={projects.rows === undefined ? "Loading…" : "No projects."}
          />
          <MoreRows list={projects} noun="projects" />
        </Card>
        <div className="fort-ptp-stack">
          {detail.error !== undefined && <Notice tone="error">{describe(detail.error)}</Notice>}
          {shown !== undefined ? (
            <Detail project={shown} now={now} />
          ) : (
            <Card>
              <p className="fort-ptp-empty">{selected === "" ? "Pick a project to see it here." : "Loading…"}</p>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
