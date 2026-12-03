import { useState } from "react";

import { useClient } from "../../api/clients.js";
import { describe } from "../../api/errors.js";
import { useRpc } from "../../api/useRpc.js";
import { Button, Card, type Column, MonoId, Notice, Pill, Table } from "../../design/index.js";
import { PrincipalKind } from "../../gen/fort/v1/common_pb.js";
import { IdentityService, type Principal } from "../../gen/fort/v1/identity_service_pb.js";
import { useNow } from "../overview/countdown.js";
import { Confirm } from "./controls.js";
import { ago, dateOnly, kindLabel, principalName } from "./format.js";
import { cappedNote, listAll } from "./paged.js";
import { useRefreshKey } from "./useAction.js";

/** Every principal, all pages, re-read after each write. */
export function usePrincipals() {
  const identity = useClient(IdentityService);
  const refresh = useRefreshKey();
  return useRpc(`principals:${String(refresh)}`, (signal) =>
    listAll<Principal>(async (pageToken, pageSize) => {
      const res = await identity.listPrincipals({ pageSize, pageToken }, { signal });
      return { items: res.principals, next: res.nextPageToken };
    }),
  );
}

/** The state pill of a principal. */
export function StatePill({ p }: { readonly p: Principal }) {
  if (p.disabled) return <Pill tone="deny" dot="square">DISABLED</Pill>;
  if (p.placeholder) return <Pill tone="ask" dot="ring">NOT SIGNED IN YET</Pill>;
  return <Pill tone="allow">ACTIVE</Pill>;
}

/** Principals (design/05 §2.12): people and service accounts, with disable and enable. */
export function Principals({ canManage }: { readonly canManage: boolean }) {
  const identity = useClient(IdentityService);
  const list = usePrincipals();
  const now = useNow(30_000);
  const [target, setTarget] = useState<Principal>();
  const rows = list.data?.items ?? [];

  const columns: Column<Principal>[] = [
    {
      key: "who",
      header: "Principal",
      render: (p) => (
        <div className="access-who">
          <span className="access-who__name">{principalName(p)}</span>
          <span className="access-who__kind">{kindLabel(p.kind)}</span>
        </div>
      ),
    },
    {
      key: "identity",
      header: "Identity",
      render: (p) =>
        p.kind === PrincipalKind.SERVICE_ACCOUNT ? (
          <MonoId value={p.name} tone="chip" />
        ) : p.kind === PrincipalKind.LOCAL_USER ? (
          <MonoId value={p.localUsername !== "" ? p.localUsername : p.id} tone="chip" />
        ) : (
          <div className="access-ident">
            <MonoId value={p.oidcSubject !== "" ? p.oidcSubject : p.id} />
            {p.oidcIssuer !== "" && <span className="access-muted">issuer {p.oidcIssuer}</span>}
          </div>
        ),
    },
    { key: "seen", header: "Last seen", render: (p) => <span className="access-muted">{ago(p.lastSeenTime, now)}</span> },
    { key: "created", header: "Created", render: (p) => <span className="access-muted">{dateOnly(p.createdTime)}</span> },
    { key: "state", header: "State", render: (p) => <StatePill p={p} /> },
    ...(canManage
      ? [{
          key: "actions",
          header: "",
          render: (p: Principal) => (
            <div className="access-actions">
              <Button size="sm" onClick={() => { setTarget(p); }}>
                {p.disabled ? "Enable…" : "Disable…"}
              </Button>
            </div>
          ),
        }]
      : []),
  ];

  const users = rows.filter((p) => p.kind === PrincipalKind.USER).length;
  return (
    <Card title="Principals" subtitle={list.data ? `${String(users)} people · ${String(rows.length - users)} other` : "Loading…"} flush>
      {list.error !== undefined && <Notice tone="error">{describe(list.error)}</Notice>}
      <Table
        caption="Principals"
        columns={columns}
        rows={rows}
        rowKey={(p) => p.id}
        empty={list.data ? "No principals yet." : "Loading principals…"}
      />
      {cappedNote(list.data) !== undefined && <p className="access-note">{cappedNote(list.data)}</p>}
      {target !== undefined && (
        <Confirm
          eyebrow={kindLabel(target.kind)}
          title={target.disabled ? `Enable ${principalName(target)}` : `Disable ${principalName(target)}`}
          icon={target.disabled ? "user" : "lock"}
          danger={!target.disabled}
          confirm={target.disabled ? "Enable" : "Disable"}
          action={() =>
            target.disabled
              ? identity.enablePrincipal({ principalId: target.id })
              : identity.disablePrincipal({ principalId: target.id })
          }
          onClose={() => { setTarget(undefined); }}
        >
          {target.disabled ? (
            <p>
              <strong>{principalName(target)}</strong> can sign in and use their roles again. Fort refuses this if it would hand
              out more than you hold (RBAC-008).
            </p>
          ) : (
            <p>
              <strong>{principalName(target)}</strong> is signed out at once: every API call and token of theirs is refused until
              someone enables them. Their bindings stay.
            </p>
          )}
        </Confirm>
      )}
    </Card>
  );
}
