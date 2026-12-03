import { useState } from "react";

import { useClient } from "../../api/clients.js";
import { describe } from "../../api/errors.js";
import { useRpc } from "../../api/useRpc.js";
import { Button, Card, type Column, Icon, MonoId, Notice, Pill, Table } from "../../design/index.js";
import { IdentityService, type RoleBinding } from "../../gen/fort/v1/identity_service_pb.js";
import { type Project, ProjectService } from "../../gen/fort/v1/project_service_pb.js";
import { BindForm } from "./BindForm.js";
import { Confirm } from "./controls.js";
import { dateOnly, scopeLabel, subjectText } from "./format.js";
import { cappedNote, listAll } from "./paged.js";
import { usePrincipals } from "./Principals.js";
import { useRefreshKey } from "./useAction.js";

/** Every project, for scope names and the bind form. */
function useProjects() {
  const projects = useClient(ProjectService);
  return useRpc("access-projects", (signal) =>
    listAll<Project>(async (pageToken, pageSize) => {
      const res = await projects.listProjects({ pageSize, pageToken }, { signal });
      return { items: res.projects, next: res.nextPageToken };
    }),
  );
}

/** Bindings (design/05 §2.12): who holds which role where, with grant and remove. */
export function Bindings({ canRoles }: { readonly canRoles: boolean }) {
  const identity = useClient(IdentityService);
  const refresh = useRefreshKey();
  const list = useRpc(`bindings:${String(refresh)}`, (signal) =>
    listAll<RoleBinding>(async (pageToken, pageSize) => {
      const res = await identity.listRoleBindings({ pageSize, pageToken }, { signal });
      return { items: res.bindings, next: res.nextPageToken };
    }),
  );
  const principals = usePrincipals().data?.items ?? [];
  const projectList = useProjects();
  const projects = projectList.data?.items ?? [];
  // ListProjects needs projects:read, which a role manager may not hold: then the form takes a
  // typed project id and says why.
  const projectsError = projectList.error !== undefined ? describe(projectList.error) : undefined;
  const [granting, setGranting] = useState(false);
  const [removing, setRemoving] = useState<RoleBinding>();
  const rows = list.data?.items ?? [];

  const columns: Column<RoleBinding>[] = [
    { key: "role", header: "Role", render: (b) => <span className="access-role__name">{b.role}</span> },
    {
      key: "scope",
      header: "Scope",
      render: (b) => {
        const s = scopeLabel(b.scope, projects);
        return (
          <div className="access-scope">
            <span className={s.id === undefined ? "access-scope__everywhere" : undefined}>{s.label}</span>
            {s.id !== undefined && <MonoId value={s.id} />}
            {b.stale && <Pill tone="ask" dot="ring">STALE</Pill>}
          </div>
        );
      },
    },
    {
      key: "subject",
      header: "Subject",
      render: (b) => {
        const s = subjectText(b.subject, principals);
        return (
          <div className="access-who">
            <span className="access-who__name">{s.text}</span>
            <span className="access-who__kind">
              {s.kind}
              {s.detail !== "" && <> · <span className="fort-mono">{s.detail}</span></>}
            </span>
          </div>
        );
      },
    },
    {
      key: "created",
      header: "Granted",
      render: (b) => (
        <div className="access-who">
          <span className="access-muted">{dateOnly(b.createdTime)}</span>
          {b.createdBy !== "" && <span className="access-who__kind">by {b.createdBy}</span>}
        </div>
      ),
    },
    ...(canRoles
      ? [{
          key: "actions",
          header: "",
          render: (b: RoleBinding) => (
            <div className="access-actions">
              <Button size="sm" onClick={() => { setRemoving(b); }}>Remove…</Button>
            </div>
          ),
        }]
      : []),
  ];

  const stale = rows.filter((b) => b.stale).length;
  const removingSubject = removing !== undefined ? subjectText(removing.subject, principals) : undefined;
  return (
    <Card
      title="Bindings"
      subtitle={list.data ? `${String(rows.length)} bindings${stale > 0 ? ` · ${String(stale)} stale` : ""}` : "Loading…"}
      action={canRoles ? <Button variant="primary" icon={<Icon name="access" />} onClick={() => { setGranting(true); }}>Grant a role…</Button> : undefined}
      flush
    >
      {list.error !== undefined && <Notice tone="error">{describe(list.error)}</Notice>}
      <Table caption="Role bindings" columns={columns} rows={rows} rowKey={(b) => b.id} empty={list.data ? "No bindings." : "Loading bindings…"} />
      {stale > 0 && <p className="access-note">Stale bindings point to a deleted project. They match nothing; a new project with the same name doesn't inherit them.</p>}
      {cappedNote(list.data) !== undefined && <p className="access-note">{cappedNote(list.data)}</p>}
      {granting && <BindForm principals={principals} projects={projects} projectsError={projectsError} onClose={() => { setGranting(false); }} />}
      {removing !== undefined && removingSubject !== undefined && (
        <Confirm
          eyebrow="Role binding"
          title={`Remove ${removing.role} from ${removingSubject.text}`}
          icon="access"
          danger
          confirm="Remove binding"
          action={() => identity.unbindRole({ bindingId: removing.id })}
          onClose={() => { setRemoving(undefined); }}
        >
          <p>
            <strong>{removingSubject.text}</strong> loses the role <strong>{removing.role}</strong> in{" "}
            <strong>{scopeLabel(removing.scope, projects).label}</strong> at once. Fort refuses this if it would leave no global
            admin.
          </p>
        </Confirm>
      )}
    </Card>
  );
}
