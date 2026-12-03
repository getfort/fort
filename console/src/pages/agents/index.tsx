import "./agents.css";

import { useState } from "react";

import { useClient } from "../../api/clients.js";
import { useRpc } from "../../api/useRpc.js";
import { Button, Card } from "../../design/index.js";
import { type Project, ProjectService } from "../../gen/fort/v1/project_service_pb.js";
import { AgentsTable, WatchNotice } from "./AgentsTable.js";
import { useAgentsWatch } from "./watch.js";

/** Agents (design/17 §2.4): the live table with a project filter. */
export default function AgentsPage() {
  const projects = useClient(ProjectService);
  const list = useRpc("projects", async (signal) => {
    // Every page, at most 50 of 1000.
    const all: Project[] = [];
    let pageToken = "";
    for (let page = 0; page < 50; page += 1) {
      const res = await projects.listProjects({ pageSize: 1000, pageToken }, { signal });
      all.push(...res.projects);
      pageToken = res.nextPageToken;
      if (pageToken === "") break;
    }
    return { projects: all };
  });
  const [project, setProject] = useState("");
  const watch = useAgentsWatch({ project });
  const names = (list.data?.projects ?? []).map((p) => p.name);
  const count = watch.agents.length;
  return (
    <div className="fort-page fort-agents">
      <header className="fort-page-head">
        <div>
          <h1>Agents</h1>
          <p className="fort-page-head__sub">
            {watch.complete ? `${count} ${count === 1 ? "agent" : "agents"}${project === "" ? "" : ` in ${project}`} · live` : "Loading agents…"}
          </p>
        </div>
      </header>
      <div className="fort-filter" role="group" aria-label="Project">
        {["", ...names].map((name) => (
          <Button
            key={name === "" ? "*" : name}
            size="sm"
            variant={name === project ? "primary" : "secondary"}
            aria-pressed={name === project}
            onClick={() => { setProject(name); }}
          >
            {name === "" ? "All projects" : name}
          </Button>
        ))}
      </div>
      <WatchNotice reconnecting={watch.reconnecting} error={watch.error} />
      <Card flush>
        <AgentsTable
          agents={watch.agents}
          empty={watch.complete ? "No agents to show. Agents appear here once a policy that declares them is applied." : "Loading agents…"}
        />
      </Card>
    </div>
  );
}
