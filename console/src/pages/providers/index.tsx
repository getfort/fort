// Providers (design/17 §2.4): the model providers of every project, one in detail with its
// rotate command and, for providers:manage, delete. Reads ListProviders, GetProvider, and
// ListProjects for names.
import "../projects/layout.css";
import "../tools/tools.css";

import { useState } from "react";

import { useSessionLifetime, useClient } from "../../api/clients.js";
import { describe } from "../../api/errors.js";
import { useRpc } from "../../api/useRpc.js";
import { Card, type Column, Notice, Pill, Table } from "../../design/index.js";
import { type Provider, ProviderService } from "../../gen/fort/v1/provider_service_pb.js";
import { pageSize, usePagedList } from "../projects/listAll.js";
import { MoreRows } from "../projects/MoreRows.js";
import { canIn, nameOf, useProjects, useWhoAmI } from "../projects/names.js";
import { ProjectFilter } from "../projects/ProjectFilter.js";
import { useQuery } from "../projects/query.js";
import { providerLook, useNow } from "../projects/state.js";
import { KIND_LABEL, MODE_LABEL } from "./commands.js";
import { Detail } from "./Detail.js";

/** `project/name` in `?provider=`. */
function parseSelection(value: string): { project: string; name: string } | undefined {
  const at = value.indexOf("/");
  return at > 0 ? { project: value.slice(0, at), name: value.slice(at + 1) } : undefined;
}

/** The Providers page; `?project=<id>` filters, `?provider=<project id>/<name>` selects one. */
export default function Page() {
  const lifetime = useSessionLifetime();
  const [params, setParams] = useQuery();
  const project = params.get("project") ?? "";
  const selection = parseSelection(params.get("provider") ?? "");
  const client = useClient(ProviderService);
  const projects = useProjects();
  const me = useWhoAmI();
  const now = useNow(30_000);
  const [revision, setRevision] = useState(0);
  const providers = usePagedList(`providers:${project}`, async (token, signal) => {
    const res = await client.listProviders({ project, pageSize, pageToken: token }, { signal });
    return { items: res.providers, next: res.nextPageToken };
  }, revision);
  const key = selection ? `${selection.project}/${selection.name}` : "";
  const detail = useRpc(`provider:${key}:${String(revision)}`, (signal) =>
    selection === undefined ? Promise.resolve(undefined) : client.getProvider(selection, { signal }).then((r) => r.provider),
  );
  const shown = detail.data !== undefined && selection !== undefined && detail.data.project === selection.project && detail.data.name === selection.name ? detail.data : undefined;
  const name = (id: string) => nameOf(projects.rows, id);
  const set = setParams;
  const columns: Column<Provider>[] = [
    {
      key: "name",
      header: "Provider",
      render: (p) => (
        <span className="fort-ptp-nowrap">
          <span className="fort-ptp-muted">{`${name(p.project)} / `}</span>
          <strong>{p.name}</strong>
        </span>
      ),
    },
    { key: "kind", header: "Kind", render: (p) => KIND_LABEL[p.kind] },
    { key: "mode", header: "Credential", render: (p) => MODE_LABEL[p.mode] },
    {
      key: "status",
      header: "Status",
      render: (p) => {
        const look = providerLook(p.status);
        return (
          <Pill tone={look.tone} dot={look.dot}>
            {look.label}
          </Pill>
        );
      },
    },
    { key: "used", header: "Used by", width: "narrow", render: (p) => p.referencedBy.length },
  ];
  return (
    <div className="fort-page">
      <header className="fort-ptp-head">
        <h1>Providers</h1>
        <p className="fort-ptp-muted">Model providers hold the credentials agents use; agents never see the keys themselves.</p>
      </header>
      <div className="fort-ptp-columns">
        <Card flush>
          <div className="fort-ptp-toolbar fort-tools-toolbar">
            <ProjectFilter
              projects={projects}
              value={project}
              onChange={(id) => {
                set({ project: id });
              }}
            />
          </div>
          {providers.error !== undefined && <Notice tone="error">{describe(providers.error)}</Notice>}
          <Table
            caption="Providers"
            columns={columns}
            rows={providers.rows ?? []}
            rowKey={(p) => p.id}
            onRowClick={(p) => {
              set({ project, provider: `${p.project}/${p.name}` });
            }}
            empty={providers.rows === undefined ? "Loading…" : "No providers."}
          />
          <MoreRows list={providers} noun="providers" />
        </Card>
        <div className="fort-ptp-stack">
          {detail.error !== undefined && <Notice tone="error">{describe(detail.error)}</Notice>}
          {shown !== undefined ? (
            <Detail
              key={shown.id}
              provider={shown}
              project={name(shown.project)}
              canManage={canIn(me, "providers:manage", shown.project)}
              now={now}
              onDeleted={() => {
                if (!lifetime.isCurrent()) return;
                set({ project });
                setRevision((r) => r + 1);
              }}
            />
          ) : (
            <Card>
              <p className="fort-ptp-empty">{selection === undefined ? "Pick a provider to see its settings and how to rotate it." : "Loading…"}</p>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
