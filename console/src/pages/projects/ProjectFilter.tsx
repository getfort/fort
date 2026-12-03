// The project filter of the Tools and Providers pages. Names come from ListProjects; past a
// 25-page batch, "More projects" continues the list so every project can be picked.
import { useId } from "react";

import { Button } from "../../design/index.js";
import type { Project } from "../../gen/fort/v1/project_service_pb.js";
import type { PagedList } from "./listAll.js";

/** A select of every project, "" for all. */
export function ProjectFilter({ projects, value, onChange }: { readonly projects: PagedList<Project>; readonly value: string; readonly onChange: (id: string) => void }) {
  const id = useId();
  const known = projects.rows ?? [];
  return (
    <>
      <label htmlFor={id} className="fort-ptp-small fort-ptp-muted">
        Project
      </label>
      <select
        id={id}
        value={value}
        onChange={(e) => {
          onChange(e.target.value);
        }}
      >
        <option value="">All projects</option>
        {value !== "" && !known.some((p) => p.id === value) && <option value={value}>{value}</option>}
        {known.map((p) => (
          <option key={p.id} value={p.id}>
            {p.name}
          </option>
        ))}
      </select>
      {projects.more && (
        <Button size="sm" disabled={projects.loading} onClick={projects.loadMore}>
          More projects
        </Button>
      )}
    </>
  );
}
