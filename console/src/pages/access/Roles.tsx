import { useState } from "react";

import { useClient } from "../../api/clients.js";
import { describe } from "../../api/errors.js";
import { useRpc } from "../../api/useRpc.js";
import { Button, Card, type Column, Icon, Notice, Pill, Table } from "../../design/index.js";
import { IdentityService, type Role } from "../../gen/fort/v1/identity_service_pb.js";
import { Confirm } from "./controls.js";
import { PERMISSIONS } from "./perm.js";
import { RoleEditor } from "./RoleEditor.js";
import { useRefreshKey } from "./useAction.js";

/** Every role, re-read after each write. */
export function useRoles() {
  const identity = useClient(IdentityService);
  const refresh = useRefreshKey();
  return useRpc(`roles:${String(refresh)}`, (signal) => identity.listRoles({}, { signal }));
}

/** A role's permissions grouped by resource: `agents  read · stop`. */
function PermissionGroups({ permissions }: { readonly permissions: readonly string[] }) {
  if (PERMISSIONS.every((p) => permissions.includes(p))) {
    return <span className="access-perms__all">All {PERMISSIONS.length} permissions</span>;
  }
  const groups = new Map<string, string[]>();
  for (const p of permissions) {
    const [resource = p, action = ""] = p.split(":");
    groups.set(resource, [...(groups.get(resource) ?? []), action]);
  }
  return (
    <ul className="access-perms">
      {[...groups].map(([resource, actions]) => (
        <li key={resource} className="access-perms__group">
          <span className="access-perms__resource">{resource}</span>
          <span className="access-perms__actions">{actions.join(" · ")}</span>
        </li>
      ))}
    </ul>
  );
}

/** Roles (design/05 §2.11, §2.12): the four built-in roles and the custom ones. */
export function Roles({ canRoles }: { readonly canRoles: boolean }) {
  const identity = useClient(IdentityService);
  const roles = useRoles();
  const [editing, setEditing] = useState<Role | "new">();
  const [deleting, setDeleting] = useState<Role>();
  const rows = [...(roles.data?.roles ?? [])].sort((a, b) => Number(b.builtin) - Number(a.builtin));
  const custom = rows.filter((r) => !r.builtin).length;

  const columns: Column<Role>[] = [
    {
      key: "name",
      header: "Role",
      render: (r) => (
        <div className="access-role">
          <span className="access-role__name">{r.name}</span>
          {r.builtin ? <Pill tone="neutral" dot="none">BUILT-IN</Pill> : <Pill tone="brand" dot="none">CUSTOM</Pill>}
        </div>
      ),
    },
    { key: "description", header: "Description", render: (r) => <span className="access-muted">{r.description !== "" ? r.description : "—"}</span> },
    { key: "permissions", header: "Permissions", width: "wide", render: (r) => <PermissionGroups permissions={r.permissions} /> },
    ...(canRoles
      ? [{
          key: "actions",
          header: "",
          render: (r: Role) =>
            r.builtin ? (
              <span className="access-muted access-actions">Read-only</span>
            ) : (
              <div className="access-actions">
                <Button size="sm" onClick={() => { setEditing(r); }}>Edit…</Button>
                <Button size="sm" onClick={() => { setDeleting(r); }}>Delete…</Button>
              </div>
            ),
        }]
      : []),
  ];

  return (
    <Card
      title="Roles"
      subtitle={roles.data ? `${String(rows.length - custom)} built-in · ${String(custom)} custom` : "Loading…"}
      action={canRoles ? <Button variant="primary" icon={<Icon name="shield" />} onClick={() => { setEditing("new"); }}>New role…</Button> : undefined}
      flush
    >
      {roles.error !== undefined && <Notice tone="error">{describe(roles.error)}</Notice>}
      <Table caption="Roles" columns={columns} rows={rows} rowKey={(r) => r.name} empty={roles.data ? "No roles." : "Loading roles…"} />
      {editing !== undefined && <RoleEditor role={editing === "new" ? undefined : editing} taken={rows.map((r) => r.name)} onClose={() => { setEditing(undefined); }} />}
      {deleting !== undefined && (
        <Confirm
          eyebrow="Custom role"
          title={`Delete ${deleting.name}`}
          icon="shield"
          danger
          confirm="Delete role"
          action={() => identity.deleteRole({ name: deleting.name })}
          onClose={() => { setDeleting(undefined); }}
        >
          <p>
            The role <strong>{deleting.name}</strong> is deleted. Fort refuses this while a binding still uses it; remove those
            bindings first.
          </p>
        </Confirm>
      )}
    </Card>
  );
}
