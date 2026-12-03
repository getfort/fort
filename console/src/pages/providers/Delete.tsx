// Delete a provider (DeleteProvider, providers:manage). The name must be typed to confirm; one
// request id per dialog (API-007). fortd refuses while an agent still references it.
import { useState } from "react";

import { useSessionLifetime, useClient } from "../../api/clients.js";
import { describe, type FortError, toFortError } from "../../api/errors.js";
import { Button, Dialog, Notice, TextField } from "../../design/index.js";
import { type Provider, ProviderService } from "../../gen/fort/v1/provider_service_pb.js";

/** The delete dialog for `provider` (project id `projectId`, shown as `label`). */
export function Delete({ provider, label, onClose, onDeleted }: { readonly provider: Provider; readonly label: string; readonly onClose: () => void; readonly onDeleted: () => void }) {
  const lifetime = useSessionLifetime();
  const client = useClient(ProviderService);
  const [requestId] = useState(() => crypto.randomUUID());
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<FortError | undefined>(undefined);
  const remove = () => {
    if (!lifetime.isCurrent()) return;
    setBusy(true);
    setError(undefined);
    client.deleteProvider({ project: provider.project, name: provider.name, requestId }).then(
      () => {
        if (!lifetime.isCurrent()) return;
        setBusy(false);
        lifetime.runIfCurrent(onDeleted);
      },
      (e: unknown) => {
        if (!lifetime.isCurrent()) return;
        setError(toFortError(e));
        setBusy(false);
      },
    );
  };
  return (
    <Dialog
      open
      title={`Delete ${label}?`}
      eyebrow="Provider"
      tone="danger"
      onClose={() => { lifetime.runIfCurrent(onClose); }}
      footer={
        <>
          <Button variant="ghost" onClick={() => { lifetime.runIfCurrent(onClose); }}>
            Cancel
          </Button>
          <Button variant="danger-solid" disabled={busy || typed !== provider.name} onClick={remove}>
            Delete provider
          </Button>
        </>
      }
    >
      <p>
        Fort removes the provider and its stored credential. Agents that still name it in the active policy keep it from being
        deleted.
      </p>
      {provider.referencedBy.length > 0 && <Notice tone="warn">{`Referenced by ${provider.referencedBy.join(", ")}.`}</Notice>}
      {error !== undefined && <Notice tone="error">{describe(error)}</Notice>}
      <TextField label={`Type ${provider.name} to confirm`} value={typed} onChange={setTyped} mono />
    </Dialog>
  );
}
