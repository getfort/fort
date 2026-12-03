import { useSessionLifetime } from "../../api/clients.js";
// One provider (GetProvider): metadata only, never a secret (API-002). Rotating is a CLI command
// (owner decision D4); deleting needs providers:manage.
import { timestampMs } from "@bufbuild/protobuf/wkt";
import { useState } from "react";

import { Button, Card, CommandLine, MonoId, Notice, Pill } from "../../design/index.js";
import type { Provider } from "../../gen/fort/v1/provider_service_pb.js";
import { ago, providerLook } from "../projects/state.js";
import { deleteCommand, KIND_LABEL, MODE_LABEL, RECOVERY, rotation } from "./commands.js";
import { Delete } from "./Delete.js";

/** Props of [`Detail`]. */
export interface DetailProps {
  readonly provider: Provider;
  /** The project's name, or its id when the name is unknown. */
  readonly project: string;
  readonly canManage: boolean;
  readonly now: number;
  readonly onDeleted: () => void;
}

/** "expires in 42 min", "expired 20 min ago". */
function expiry(at: number, now: number): string {
  const min = Math.round(Math.abs(at - now) / 60_000);
  const span = min < 120 ? `${String(min)} min` : `${String(Math.round(min / 60))} h`;
  return at >= now ? `expires in ${span}` : `expired ${span} ago`;
}

const names = (list: readonly string[]) => (list.length > 0 ? list.join(", ") : "—");

/** The detail of one provider. */
export function Detail({ provider, project, canManage, now, onDeleted }: DetailProps) {
  const lifetime = useSessionLifetime();
  const [deleting, setDeleting] = useState(false);
  const look = providerLook(provider.status);
  const label = `${project}/${provider.name}`;
  const rotate = rotation(provider, project);
  const when = (t: typeof provider.createdAt) => (t ? ago(timestampMs(t), now) : undefined);
  return (
    <section aria-label={`Provider ${label}`}>
      <Card title={provider.name} subtitle={`${KIND_LABEL[provider.kind]} in ${project}`}>
        {provider.status === "degraded" && (
          <Notice tone="error">{RECOVERY[provider.recovery] ?? `Degraded (${provider.recovery || "no recovery action"}).`}</Notice>
        )}
        <dl className="fort-ptp-facts">
          <dt>Status</dt>
          <dd>
            <Pill tone={look.tone} dot={look.dot}>
              {look.label}
            </Pill>
          </dd>
          <dt>Credential</dt>
          <dd>{MODE_LABEL[provider.mode]}</dd>
          {provider.credentialExpiresAt && (
            <>
              <dt>Expiry</dt>
              <dd>{expiry(timestampMs(provider.credentialExpiresAt), now)}</dd>
            </>
          )}
          <dt>Secret variables</dt>
          <dd className="fort-ptp-mono">{names(provider.credentialEnv)}</dd>
          <dt>Config variables</dt>
          <dd className="fort-ptp-mono">{names(provider.configEnv)}</dd>
          <dt>Used by</dt>
          <dd>{names(provider.referencedBy)}</dd>
          <dt>Profile</dt>
          <dd>
            <span className="fort-ptp-mono">{provider.profileId}</span>{" "}
            {provider.profileSha256 !== "" && <MonoId value={provider.profileSha256} prefix={12} tone="chip" />}
          </dd>
          <dt>Created</dt>
          <dd>{[provider.createdBy, when(provider.createdAt)].filter(Boolean).join(", ") || "—"}</dd>
          <dt>Rotated</dt>
          <dd>{[provider.rotatedBy, when(provider.rotatedAt)].filter(Boolean).join(", ") || "never"}</dd>
        </dl>
        <div className="fort-ptp-section">
          <h3>Settings</h3>
          <pre className="fort-ptp-json">{JSON.stringify(provider.params ?? {}, null, 2)}</pre>
        </div>
        <div className="fort-ptp-section">
          <h3>Rotate the credential</h3>
          {rotate.command !== undefined && <CommandLine command={rotate.command} label={`rotate ${label}`} />}
          <span className="fort-ptp-small fort-ptp-muted">{rotate.note}</span>
        </div>
        {canManage ? (
          <div className="fort-ptp-actions">
            <Button
              variant="danger"
              onClick={() => {
                if (lifetime.isCurrent()) setDeleting(true);
              }}
            >
              Delete…
            </Button>
          </div>
        ) : (
          <div className="fort-ptp-section">
            <span className="fort-ptp-small fort-ptp-muted">Deleting needs providers:manage in this project. From a terminal:</span>
            <CommandLine command={deleteCommand(provider, project)} label={`delete ${label}`} />
          </div>
        )}
      </Card>
      {deleting && (
        <Delete
          provider={provider}
          label={label}
          onClose={() => {
            if (!lifetime.isCurrent()) return;
            setDeleting(false);
          }}
          onDeleted={() => {
            if (!lifetime.isCurrent()) return;
            setDeleting(false);
            lifetime.runIfCurrent(onDeleted);
          }}
        />
      )}
    </section>
  );
}
