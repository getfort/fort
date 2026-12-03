// The confirm step for an apply that removes projects (API-012). The list is the server's
// refusal, whole: the diff above is capped and can leave a removal out, so nothing here is read
// from it. Each project's name must be typed before the apply is sent with `allowRemovals`.
import { useState } from "react";

import { Button, Notice, TextField } from "../../design/index.js";

/** One project the server refused to remove without confirmation. */
export interface RemovedProject {
  readonly name: string;
  /** The server's text, e.g. "removes 2 agents". */
  readonly detail: string;
}

/** The projects of a `project_removal_not_confirmed` refusal (`projects/<name>` violations). */
export function removedProjects(violations: readonly { field: string; description: string }[]): RemovedProject[] {
  return violations.map((v) => ({ name: v.field.replace(/^projects\//, ""), detail: v.description }));
}

/** Type each project's name, then remove and apply. */
export function RemovalConfirm(props: {
  readonly projects: readonly RemovedProject[];
  readonly applying: boolean;
  readonly onConfirm: () => void;
  readonly onCancel: () => void;
}) {
  const [typed, setTyped] = useState<Readonly<Record<string, string>>>({});
  const ready = props.projects.length > 0 && props.projects.every((p) => typed[p.name] === p.name);
  return (
    <div className="policy-removal" role="alert">
      <Notice tone="warn">
        This apply removes {props.projects.length === 1 ? "a project" : "projects"}, with everything in {props.projects.length === 1 ? "it" : "them"}. Type each name to confirm.
      </Notice>
      {props.projects.map((p) => (
        <div key={p.name} className="policy-removal__row">
          <p>
            <strong className="fort-mono">{p.name}</strong> <span className="policy-muted">{p.detail}</span>
          </p>
          <TextField
            label={`Type ${p.name} to confirm`}
            value={typed[p.name] ?? ""}
            onChange={(v) => {
              setTyped((t) => ({ ...t, [p.name]: v }));
            }}
          />
        </div>
      ))}
      <div className="policy__actions">
        <Button variant="primary" disabled={!ready || props.applying} onClick={props.onConfirm}>
          Remove and apply
        </Button>
        <Button onClick={props.onCancel}>Cancel</Button>
      </div>
    </div>
  );
}
