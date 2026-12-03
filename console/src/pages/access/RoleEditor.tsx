import { useState } from "react";

import { useSessionLifetime, useClient } from "../../api/clients.js";
import { Button, Dialog, Icon, MonoId, Notice, TextField } from "../../design/index.js";
import { IdentityService, type Role } from "../../gen/fort/v1/identity_service_pb.js";
import { GLOBAL_ONLY, PERMISSIONS } from "./perm.js";
import { useAction } from "./useAction.js";

const NAME = /^[a-z][a-z0-9-]{1,62}$/;
const BUILTIN = new Set(["admin", "operator", "approver", "viewer"]);
const DESCRIPTION_MAX = 256;

/** Why `name` can't be a new custom role's name (design/05 §2.12), if it can't.
 * @public (unit-tested) */
export function roleNameProblem(name: string, taken: readonly string[]): string | undefined {
  if (name === "") return undefined;
  if (!NAME.test(name)) return "2–63 characters: lowercase letters, digits and dashes, starting with a letter.";
  if (BUILTIN.has(name)) return "That is a built-in role.";
  if (name.startsWith("builtin") || name.startsWith("arc-")) return "Names starting with builtin or arc- are reserved.";
  if (taken.includes(name)) return "A role with this name exists.";
  return undefined;
}

/** The permission catalogue grouped by resource. */
const GROUPS = PERMISSIONS.reduce<Map<string, string[]>>((m, p) => {
  const resource = p.split(":")[0] ?? p;
  m.set(resource, [...(m.get(resource) ?? []), p]);
  return m;
}, new Map());

/** Create or edit a custom role: name (fixed when editing), description and permissions. */
export function RoleEditor({ role, taken, onClose }: { readonly role: Role | undefined; readonly taken: readonly string[]; readonly onClose: () => void }) {
  const lifetime = useSessionLifetime();
  const identity = useClient(IdentityService);
  const [name, setName] = useState(role?.name ?? "");
  const [description, setDescription] = useState(role?.description ?? "");
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set(role?.permissions ?? []));
  const put = useAction(() => identity.putRole({ role: { name, description, permissions: PERMISSIONS.filter((p) => picked.has(p)) } }));
  const nameError = role === undefined ? roleNameProblem(name, taken) : undefined;
  const ready = name !== "" && nameError === undefined && picked.size > 0 && description.length <= DESCRIPTION_MAX;

  const toggle = (p: string) => {
    const next = new Set(picked);
    if (next.has(p)) next.delete(p);
    else next.add(p);
    setPicked(next);
  };
  const submit = async () => {
    if (!lifetime.isCurrent() || !ready) return;
    const done = await put.run();
    if (done !== undefined) lifetime.runIfCurrent(onClose);
  };

  return (
    <Dialog
      open
      icon={<Icon name="shield" size={22} />}
      eyebrow={role === undefined ? "Custom role" : "Edit custom role"}
      title={role === undefined ? "New role" : `Edit ${role.name}`}
      onClose={() => { lifetime.runIfCurrent(onClose); }}
      footer={
        <>
          <span className="access-dialog__count">{`${String(picked.size)} of ${String(PERMISSIONS.length)} permissions`}</span>
          <Button variant="ghost" onClick={() => { lifetime.runIfCurrent(onClose); }}>Cancel</Button>
          <Button variant="primary" disabled={!ready || put.busy} onClick={() => { void submit(); }}>
            {put.busy ? "Saving…" : role === undefined ? "Create role" : "Save role"}
          </Button>
        </>
      }
    >
      {role === undefined ? (
        <TextField
          label="Name"
          hint="lowercase, e.g. incident-responder"
          value={name}
          onChange={setName}
          mono
          autoFocus
          {...(nameError !== undefined ? { error: nameError } : {})}
        />
      ) : (
        <p className="access-fixed">
          Name <MonoId value={role.name} tone="chip" />
        </p>
      )}
      <TextField label="Description" value={description} onChange={setDescription} maxLength={DESCRIPTION_MAX} multiline />
      <fieldset className="access-picker">
        <legend className="fort-field__label">Permissions</legend>
        {[...GROUPS].map(([resource, perms]) => (
          <div key={resource} className="access-picker__group">
            <span className="access-picker__resource">{resource}</span>
            <div className="access-picker__items">
              {perms.map((p) => (
                <label key={p} className={`access-picker__item${picked.has(p) ? " access-picker__item--on" : ""}`}>
                  <input type="checkbox" checked={picked.has(p)} onChange={() => { toggle(p); }} />
                  <span className="visually-hidden">{resource}:</span>
                  {p.split(":")[1]}
                  {GLOBAL_ONLY.has(p) && <span className="access-picker__global">global only</span>}
                </label>
              ))}
            </div>
          </div>
        ))}
      </fieldset>
      {put.error !== undefined && <Notice tone="error">{put.error}</Notice>}
    </Dialog>
  );
}
