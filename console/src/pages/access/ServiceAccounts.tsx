import { timestampMs } from "@bufbuild/protobuf/wkt";
import { useState } from "react";

import { useSessionLifetime, useClient } from "../../api/clients.js";
import { describe } from "../../api/errors.js";
import { useRpc } from "../../api/useRpc.js";
import { Button, Card, type Column, Dialog, Icon, MonoId, Notice, Pill, Table, TextField } from "../../design/index.js";
import { PrincipalKind } from "../../gen/fort/v1/common_pb.js";
import { IdentityService, type Principal, type TokenInfo } from "../../gen/fort/v1/identity_service_pb.js";
import { useNow } from "../overview/countdown.js";
import { Confirm } from "./controls.js";
import { dateOnly, principalName } from "./format.js";
import { IssueToken } from "./IssueToken.js";
import { cappedNote, listAll } from "./paged.js";
import { StatePill, usePrincipals } from "./Principals.js";
import { useAction, useRefreshKey } from "./useAction.js";

const NAME = /^[a-z][a-z0-9-]{1,62}$/;

function TokenState({ t, now }: { readonly t: TokenInfo; readonly now: number }) {
  if (t.revokedTime !== undefined) return <Pill tone="deny" dot="square">REVOKED</Pill>;
  if (t.expiresTime !== undefined && timestampMs(t.expiresTime) <= now) return <Pill tone="neutral" dot="ring">EXPIRED</Pill>;
  return <Pill tone="allow">ACTIVE</Pill>;
}

/** One account's tokens: prefixes only, never a secret. */
function Tokens({ account, canManage }: { readonly account: Principal; readonly canManage: boolean }) {
  const identity = useClient(IdentityService);
  const refresh = useRefreshKey();
  const now = useNow(30_000);
  const [revoking, setRevoking] = useState<TokenInfo>();
  const list = useRpc(`tokens:${account.id}:${String(refresh)}`, (signal) =>
    listAll<TokenInfo>(async (pageToken, pageSize) => {
      const res = await identity.listTokens({ principalId: account.id, pageSize, pageToken }, { signal });
      return { items: res.tokens, next: res.nextPageToken };
    }),
  );
  const columns: Column<TokenInfo>[] = [
    { key: "prefix", header: "Token", render: (t) => <MonoId value={t.prefix} tone="chip" /> },
    { key: "description", header: "Description", render: (t) => (t.description !== "" ? t.description : <span className="access-muted">—</span>) },
    { key: "created", header: "Created", render: (t) => <span className="access-muted">{dateOnly(t.createdTime)}</span> },
    { key: "expires", header: "Expires", render: (t) => <span className="access-muted">{dateOnly(t.expiresTime)}</span> },
    { key: "state", header: "State", render: (t) => <TokenState t={t} now={now} /> },
    ...(canManage
      ? [{
          key: "actions",
          header: "",
          render: (t: TokenInfo) =>
            t.revokedTime === undefined ? (
              <div className="access-actions">
                <Button size="sm" onClick={() => { setRevoking(t); }}>Revoke…</Button>
              </div>
            ) : null,
        }]
      : []),
  ];
  return (
    <div className="access-sa__tokens">
      {list.error !== undefined && <Notice tone="error">{describe(list.error)}</Notice>}
      <Table caption={`Tokens of ${principalName(account)}`} columns={columns} rows={list.data?.items ?? []} rowKey={(t) => t.id} empty={list.data ? "No tokens issued." : "Loading tokens…"} />
      {cappedNote(list.data) !== undefined && <p className="access-note">{cappedNote(list.data)}</p>}
      {revoking !== undefined && (
        <Confirm
          eyebrow={`Token · ${principalName(account)}`}
          title={`Revoke ${revoking.prefix}`}
          icon="lock"
          danger
          confirm="Revoke token"
          action={() => identity.revokeToken({ tokenId: revoking.id })}
          onClose={() => { setRevoking(undefined); }}
        >
          <p>Anything using this token is refused from its next call. Revoking can't be undone; issue a new token instead.</p>
        </Confirm>
      )}
    </div>
  );
}

/** "New service account…": name and display name. */
function CreateAccount({ taken, onClose }: { readonly taken: readonly string[]; readonly onClose: () => void }) {
  const lifetime = useSessionLifetime();
  const identity = useClient(IdentityService);
  const [name, setName] = useState("");
  const [display, setDisplay] = useState("");
  const create = useAction(() => identity.createServiceAccount({ name, display: display.trim() }));
  const problem = name === "" ? undefined : !NAME.test(name) ? "2–63 characters: lowercase letters, digits and dashes, starting with a letter." : taken.includes(name) ? "A service account with this name exists." : undefined;
  const ready = name !== "" && problem === undefined;
  const submit = async () => {
    if (!lifetime.isCurrent() || !ready) return;
    const done = await create.run();
    if (done !== undefined) lifetime.runIfCurrent(onClose);
  };
  return (
    <Dialog
      open
      icon={<Icon name="system" size={22} />}
      eyebrow="Service account"
      title="New service account"
      onClose={() => { lifetime.runIfCurrent(onClose); }}
      footer={
        <>
          <Button variant="ghost" onClick={() => { lifetime.runIfCurrent(onClose); }}>Cancel</Button>
          <Button variant="primary" disabled={!ready || create.busy} onClick={() => { void submit(); }}>{create.busy ? "Creating…" : "Create"}</Button>
        </>
      }
    >
      <TextField label="Name" hint="e.g. ci-deployer" value={name} onChange={setName} mono autoFocus {...(problem !== undefined ? { error: problem } : {})} />
      <TextField label="Display name" value={display} onChange={setDisplay} maxLength={256} />
      <p className="access-hint">A service account has no groups and can't approve. It gets roles only through bindings, and signs in with tokens.</p>
      {create.error !== undefined && <Notice tone="error">{create.error}</Notice>}
    </Dialog>
  );
}

/** Service accounts and their tokens (design/05 §2.4, §2.5). */
export function ServiceAccounts({ canManage }: { readonly canManage: boolean }) {
  const identity = useClient(IdentityService);
  const list = usePrincipals();
  const accounts = (list.data?.items ?? []).filter((p) => p.kind === PrincipalKind.SERVICE_ACCOUNT);
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const [creating, setCreating] = useState(false);
  const [issuing, setIssuing] = useState<Principal>();
  const [deleting, setDeleting] = useState<Principal>();
  const toggle = (id: string) => {
    const next = new Set(open);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setOpen(next);
  };

  return (
    <Card
      title="Service accounts"
      subtitle={list.data ? `${String(accounts.length)} accounts · tokens show their prefix only` : "Loading…"}
      action={canManage ? <Button variant="primary" icon={<Icon name="system" />} onClick={() => { setCreating(true); }}>New service account…</Button> : undefined}
      flush
    >
      {list.error !== undefined && <Notice tone="error">{describe(list.error)}</Notice>}
      {list.data !== undefined && accounts.length === 0 && <p className="access-empty">No service accounts yet.</p>}
      <ul className="access-sa-list">
        {accounts.map((a) => {
          const expanded = open.has(a.id);
          return (
            <li key={a.id} className="access-sa">
              <div className="access-sa__head">
                <button type="button" className="access-sa__toggle" aria-expanded={expanded} onClick={() => { toggle(a.id); }}>
                  <span className={`access-sa__chevron${expanded ? " access-sa__chevron--open" : ""}`} aria-hidden="true"><Icon name="chevron" /></span>
                  <span className="access-sa__name">{a.name !== "" ? a.name : a.id}</span>
                  {a.display !== "" && a.display !== a.name && <span className="access-muted">{a.display}</span>}
                  <span className="visually-hidden">{expanded ? " (hide tokens)" : " (show tokens)"}</span>
                </button>
                <StatePill p={a} />
                <span className="access-sa__since">since {dateOnly(a.createdTime)}</span>
                {canManage && (
                  <div className="access-actions">
                    {!a.disabled && <Button size="sm" icon={<Icon name="lock" />} onClick={() => { setIssuing(a); }}>Issue token…</Button>}
                    <Button size="sm" onClick={() => { setDeleting(a); }}>Delete…</Button>
                  </div>
                )}
              </div>
              {expanded && <Tokens account={a} canManage={canManage} />}
            </li>
          );
        })}
      </ul>
      {cappedNote(list.data) !== undefined && <p className="access-note">{cappedNote(list.data)}</p>}
      {creating && <CreateAccount taken={accounts.map((a) => a.name)} onClose={() => { setCreating(false); }} />}
      {issuing !== undefined && (
        <IssueToken
          account={issuing}
          onClose={() => {
            setOpen(new Set(open).add(issuing.id));
            setIssuing(undefined);
          }}
        />
      )}
      {deleting !== undefined && (
        <Confirm
          eyebrow="Service account"
          title={`Delete ${principalName(deleting)}`}
          icon="system"
          danger
          confirm="Delete service account"
          action={() => identity.deleteServiceAccount({ principalId: deleting.id })}
          onClose={() => { setDeleting(undefined); }}
        >
          <p>
            Deleting <strong>{principalName(deleting)}</strong> revokes all its tokens and removes all its bindings. The account is
            disabled for good; its name and id are never reused. Fort refuses this if it would leave no global admin.
          </p>
        </Confirm>
      )}
    </Card>
  );
}
