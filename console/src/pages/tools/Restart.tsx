// Restart a tool server (RestartTool, tools:manage): a forced rolling replace with the same spec.
// One request id per dialog, so a double click restarts once (API-007).
import { useState } from "react";

import { useSessionLifetime, useClient } from "../../api/clients.js";
import { describe, type FortError, toFortError } from "../../api/errors.js";
import { Button, Dialog, Notice, Pill } from "../../design/index.js";
import { type ToolServer, ToolService } from "../../gen/fort/v1/tool_service_pb.js";
import { serverLook } from "../projects/state.js";

/** The restart dialog for `server`; `label` is `project/server`. */
export function Restart({ server, label, onClose, onDone }: { readonly server: ToolServer; readonly label: string; readonly onClose: () => void; readonly onDone: () => void }) {
  const lifetime = useSessionLifetime();
  const client = useClient(ToolService);
  const [requestId] = useState(() => crypto.randomUUID());
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ToolServer | undefined>(undefined);
  const [error, setError] = useState<FortError | undefined>(undefined);
  const restart = () => {
    if (!lifetime.isCurrent()) return;
    setBusy(true);
    setError(undefined);
    client.restartTool({ toolServerId: server.id, requestId }).then(
      (res) => {
        if (!lifetime.isCurrent()) return;
        setResult(res.toolServer);
        setBusy(false);
        lifetime.runIfCurrent(onDone);
      },
      (e: unknown) => {
        if (!lifetime.isCurrent()) return;
        setError(toFortError(e));
        setBusy(false);
      },
    );
  };
  const look = result !== undefined ? serverLook(result.state) : undefined;
  return (
    <Dialog
      open
      title={`Restart ${label}?`}
      eyebrow="Tool server"
      onClose={() => { lifetime.runIfCurrent(onClose); }}
      footer={
        result !== undefined ? (
          <Button variant="primary" onClick={() => { lifetime.runIfCurrent(onClose); }}>
            Done
          </Button>
        ) : (
          <>
            <Button variant="ghost" onClick={() => { lifetime.runIfCurrent(onClose); }}>
              Cancel
            </Button>
            <Button variant="primary" disabled={busy} onClick={restart}>
              Restart
            </Button>
          </>
        )
      }
    >
      <p>Fort replaces the container with a new one from the same image and settings. Calls in flight may fail and be retried.</p>
      {error !== undefined && <Notice tone="error">{describe(error)}</Notice>}
      {look !== undefined && (
        <p>
          Restart requested. Now{" "}
          <Pill tone={look.tone} dot={look.dot}>
            {look.label}
          </Pill>
        </p>
      )}
    </Dialog>
  );
}
