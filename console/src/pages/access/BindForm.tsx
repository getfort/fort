import type { MessageInitShape } from "@bufbuild/protobuf";
import { useState } from "react";

import { useSessionLifetime, useClient } from "../../api/clients.js";
import { Button, Dialog, Icon, Notice, TextField } from "../../design/index.js";
import { PrincipalKind } from "../../gen/fort/v1/common_pb.js";
import { IdentityService, type Principal, type SubjectSchema } from "../../gen/fort/v1/identity_service_pb.js";
import type { Project } from "../../gen/fort/v1/project_service_pb.js";
import { Segmented, Select } from "./controls.js";
import { principalName } from "./format.js";
import { useRoles } from "./Roles.js";
import { useAction } from "./useAction.js";

type SubjectKind = "user" | "oidc" | "group" | "sa";
type ScopeKind = "global" | "project";

const SUBJECTS: readonly (readonly [SubjectKind, string])[] = [
  ["user", "User"],
  ["oidc", "OIDC subject"],
  ["group", "Group"],
  ["sa", "Service account"],
];

/** The binding's subject from the form, if it is complete. The issuer, subject and group are sent
 *  exactly as typed: the server keeps them verbatim, so "ops " and "ops" are different groups. */
function subjectOf(kind: SubjectKind, pick: string, issuer: string, value: string): MessageInitShape<typeof SubjectSchema> | undefined {
  if (kind === "user") return pick !== "" ? { kind: { case: "userId", value: pick } } : undefined;
  if (kind === "sa") return pick !== "" ? { kind: { case: "serviceAccountId", value: pick } } : undefined;
  if (issuer === "" || value === "") return undefined;
  return kind === "oidc"
    ? { kind: { case: "oidc", value: { issuerName: issuer, subject: value } } }
    : { kind: { case: "group", value: { issuerName: issuer, name: value } } };
}

/** Props of [`BindForm`]. `projectsError` is set when ListProjects failed (e.g. no projects:read). */
export interface BindFormProps {
  readonly principals: readonly Principal[];
  readonly projects: readonly Project[];
  readonly projectsError: string | undefined;
  readonly onClose: () => void;
}

/** The picker's "type an id" choice. Project ids start with `prj_`, so it can't collide. */
const TYPED = "typed:";

/** "Grant a role": role, scope (`global` or `project:<id>`) and subject (design/05 §2.12).
 *  ListProjects shows only the projects the caller may read (API-004), so a project can always be
 *  typed by id instead; with no list, or a failed one, typing is the only way. The server checks
 *  the id either way. */
export function BindForm({ principals, projects, projectsError, onClose }: BindFormProps) {
  const lifetime = useSessionLifetime();
  const identity = useClient(IdentityService);
  const roles = useRoles().data?.roles ?? [];
  const [role, setRole] = useState("");
  const [scopeKind, setScopeKind] = useState<ScopeKind>("project");
  const [project, setProject] = useState("");
  const [typing, setTyping] = useState(false);
  const [kind, setKind] = useState<SubjectKind>("user");
  const [pick, setPick] = useState("");
  const [issuer, setIssuer] = useState("");
  const [value, setValue] = useState("");

  const typed = typing || projectsError !== undefined || projects.length === 0;
  const projectId = project.trim();
  const scope = scopeKind === "global" ? "global" : projectId !== "" && !/\s/.test(projectId) ? `project:${projectId}` : "";
  const subject = subjectOf(kind, pick, issuer, value);
  const bind = useAction(() => identity.bindRole({ binding: { role, scope, ...(subject !== undefined ? { subject } : {}) } }));
  const ready = role !== "" && scope !== "" && subject !== undefined;
  const enabled = principals.filter((p) => !p.disabled);
  const users = enabled.filter((p) => p.kind === PrincipalKind.USER || p.kind === PrincipalKind.LOCAL_USER);
  const accounts = enabled.filter((p) => p.kind === PrincipalKind.SERVICE_ACCOUNT);

  const submit = async () => {
    if (!lifetime.isCurrent() || !ready) return;
    const done = await bind.run();
    if (done !== undefined) lifetime.runIfCurrent(onClose);
  };
  const changeKind = (k: SubjectKind) => {
    setKind(k);
    setPick("");
    setValue("");
  };

  return (
    <Dialog
      open
      icon={<Icon name="access" size={22} />}
      eyebrow="Role binding"
      title="Grant a role"
      onClose={() => { lifetime.runIfCurrent(onClose); }}
      footer={
        <>
          <Button variant="ghost" onClick={() => { lifetime.runIfCurrent(onClose); }}>Cancel</Button>
          <Button variant="primary" disabled={!ready || bind.busy} onClick={() => { void submit(); }}>
            {bind.busy ? "Granting…" : "Grant role"}
          </Button>
        </>
      }
    >
      <Select
        label="Role"
        value={role}
        placeholder="Choose a role…"
        options={roles.map((r) => [r.name, r.builtin ? `${r.name} (built-in)` : r.name])}
        onChange={setRole}
      />
      <Segmented<ScopeKind> label="Scope" value={scopeKind} options={[["project", "One project"], ["global", "Everywhere"]]} onChange={setScopeKind} />
      {scopeKind === "project" && projectsError === undefined && projects.length > 0 && (
        <Select
          label="Project"
          value={typing ? TYPED : project}
          placeholder="Choose a project…"
          options={[...projects.map((p): readonly [string, string] => [p.id, p.name]), [TYPED, "Another project: type its id…"]]}
          onChange={(v) => {
            setTyping(v === TYPED);
            setProject(v === TYPED ? "" : v);
          }}
        />
      )}
      {scopeKind === "project" && projectsError !== undefined && (
        <Notice tone="warn">{`Fort couldn't list the projects (${projectsError}). Type the project id instead.`}</Notice>
      )}
      {scopeKind === "project" && projectsError === undefined && projects.length === 0 && (
        <p className="access-hint">You can't see any projects; type the id of the project to grant in.</p>
      )}
      {scopeKind === "project" && typed && <TextField label="Project id" hint="e.g. prj_payments" value={project} onChange={setProject} mono />}
      {scopeKind === "global" && (
        <p className="access-hint">A global binding applies in every project and to Fort itself.</p>
      )}
      <Segmented<SubjectKind> label="Subject" value={kind} options={SUBJECTS} onChange={changeKind} />
      {kind === "user" && (
        <Select label="User" value={pick} placeholder="Choose a user…" options={users.map((p) => [p.id, `${principalName(p)} · ${p.oidcSubject !== "" ? p.oidcSubject : p.id}`])} onChange={setPick} />
      )}
      {kind === "sa" && (
        <Select label="Service account" value={pick} placeholder="Choose a service account…" options={accounts.map((p) => [p.id, p.name !== "" ? p.name : p.id])} onChange={setPick} />
      )}
      {(kind === "oidc" || kind === "group") && (
        <div className="access-pair">
          <TextField label="Issuer name" hint="as configured in fort.toml" value={issuer} onChange={setIssuer} mono />
          <TextField label={kind === "oidc" ? "Subject" : "Group name"} value={value} onChange={setValue} mono />
        </div>
      )}
      {kind === "oidc" && <p className="access-hint">Someone who hasn't signed in yet gets a placeholder that becomes theirs at first sign-in.</p>}
      {bind.error !== undefined && <Notice tone="error">{bind.error}</Notice>}
    </Dialog>
  );
}
