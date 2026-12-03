// A project's tool secrets: metadata only, never values (API-002, owner decision D4). Setting or
// removing one is done with the CLI command shown for it.
import { timestampMs } from "@bufbuild/protobuf/wkt";

import { useClient } from "../../api/clients.js";
import { describe } from "../../api/errors.js";
import { useRpc } from "../../api/useRpc.js";
import { Card, type Column, CommandLine, Notice, Table } from "../../design/index.js";
import { ToolSecretKind, type ToolSecretMeta, ToolService } from "../../gen/fort/v1/tool_service_pb.js";
import { ago } from "../projects/state.js";
import { newSecretCommand, secretRmCommand, secretSetCommand } from "./commands.js";

/** The secrets of project `projectId`, shown under its name `project`. */
export function Secrets({ projectId, project, now }: { readonly projectId: string; readonly project: string; readonly now: number }) {
  const client = useClient(ToolService);
  // Each answer carries the project it was asked for, so another project's names never show here.
  const list = useRpc(`secrets:${projectId}`, (signal) =>
    client.listToolSecrets({ project: projectId }, { signal }).then((r) => ({ projectId, secrets: r.secrets })),
  );
  const loaded = list.data?.projectId === projectId ? list.data.secrets : undefined;
  const secrets = loaded ?? [];
  const columns: Column<ToolSecretMeta>[] = [
    { key: "name", header: "Secret", render: (s) => <span className="fort-ptp-mono">{s.name}</span> },
    { key: "kind", header: "Kind", render: (s) => (s.kind === ToolSecretKind.REGISTRY ? "registry login" : "value") },
    { key: "version", header: "Version", width: "narrow", render: (s) => `v${String(s.version)}` },
    { key: "by", header: "Set by", render: (s) => s.createdBy?.display || s.createdBy?.id || "" },
    { key: "updated", header: "Updated", render: (s) => (s.updatedTime ? ago(timestampMs(s.updatedTime), now) : "—") },
  ];
  return (
    <section aria-label={`Secrets in ${project}`}>
      <Card title="Tool secrets" subtitle={project} flush>
        <Notice tone="info">Values are never shown here. To set or replace one, save the new value in the file the command names, run the command in a terminal, then delete the file.</Notice>
        {list.error !== undefined && <Notice tone="error">{describe(list.error)}</Notice>}
        <Table
          caption={`Secrets in ${project}`}
          columns={columns}
          rows={secrets}
          rowKey={(s) => s.name}
          empty={loaded === undefined && list.error === undefined ? "Loading…" : "No tool secrets in this project."}
        />
        <div className="fort-tools-cmds">
          {secrets.map((s) => (
            <div key={s.name} className="fort-tools-cmd">
              <span className="fort-ptp-small fort-ptp-muted">{`Set a new value for ${s.name}`}</span>
              <CommandLine command={secretSetCommand(project, s.name, s.kind)} label={`set ${s.name}`} />
            </div>
          ))}
          <div className="fort-tools-cmd">
            <span className="fort-ptp-small fort-ptp-muted">Add a secret</span>
            <CommandLine command={newSecretCommand(project)} label="add a secret" />
          </div>
          {secrets[0] !== undefined && (
            <div className="fort-tools-cmd">
              <span className="fort-ptp-small fort-ptp-muted">Remove one (the console doesn't delete secrets)</span>
              <CommandLine command={secretRmCommand(project, secrets[0].name)} label={`remove ${secrets[0].name}`} />
            </div>
          )}
        </div>
      </Card>
    </section>
  );
}
