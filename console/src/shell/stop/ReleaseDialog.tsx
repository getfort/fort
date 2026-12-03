import "./stop.css";

import { useRef, useState } from "react";

import { useSessionLifetime, useClient, useSession } from "../../api/clients.js";
import { describe, type FortError, toFortError } from "../../api/errors.js";
import { Button, Dialog, Icon, Notice, TextField } from "../../design/index.js";
import { type Agent, AgentService, AgentState, StopScope } from "../../gen/fort/v1/agent_service_pb.js";
import { useAgentsWatch } from "../../pages/agents/watch.js";
import { ignore, SENT, useDialogRequestId } from "./requestId.js";

/** Props of [`ReleaseDialog`]: release `agent`'s own stop, or the global stop when undefined. */
export interface ReleaseDialogProps {
  readonly open: boolean;
  readonly agent: Agent | undefined;
  readonly onClose: () => void;
}

/** Release (design/17 §3.5): a reason, one `request_id` per opening (API-007). Only rendered
 *  for `system:admin`; the server decides, and its error is shown (STP-004). */
export function ReleaseDialog(props: ReleaseDialogProps) {
  const requestId = useDialogRequestId(props.open);
  if (!props.open) return null;
  return <OpenReleaseDialog {...props} requestId={requestId} />;
}

/** What `released` (a count of stops released, `StopSwitch::release`) means for each call. */
function releasedText(agent: Agent | undefined, released: number): string {
  if (agent === undefined) return released > 0 ? "The global stop is released." : "There was no global stop to release.";
  return released > 0 ? "This agent's stop is released." : "This agent had no stop of its own to release.";
}

function OpenReleaseDialog({ agent, onClose, requestId }: ReleaseDialogProps & { readonly requestId: string }) {
  const lifetime = useSessionLifetime();
  const session = useSession();
  const api = useClient(AgentService);
  const watch = useAgentsWatch();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const inFlight = useRef(false);
  const [error, setError] = useState<FortError | undefined>();
  const [released, setReleased] = useState<number | undefined>();
  const name = agent ? `${agent.projectName}/${agent.name}` : "";

  // API-007: the first submit freezes the reason with the request_id; retries resend it.
  const sent = useRef<string>(undefined);
  const [locked, setLocked] = useState(false);
  const submit = async () => {
    if (!lifetime.isCurrent() || inFlight.current || reason.trim() === "") return;
    sent.current ??= reason;
    setLocked(true);
    const frozen = sent.current;
    inFlight.current = true;
    setBusy(true);
    setError(undefined);
    try {
      const res = agent
        ? await api.releaseAgent({ agentId: agent.id, reason: frozen, requestId })
        : await api.releaseAll({ reason: frozen, requestId });
      if (lifetime.isCurrent()) setReleased(res.released);
    } catch (e) {
      if (lifetime.isCurrent()) setError(toFortError(e));
    } finally {
      if (lifetime.isCurrent()) { inFlight.current = false; setBusy(false); }
    }
  };

  // The agents' states come from the live watch, never from the count.
  const globalActive = watch.agents.some((a) => a.stopScope === StopScope.ALL);
  const ownStops = watch.agents.some((a) => a.state === AgentState.STOPPED && a.stopScope === StopScope.AGENT);

  return (
    <Dialog
      open
      icon={<Icon name="lock" size={22} />}
      eyebrow={`Stop switch · ${session.environmentName}`}
      title={agent ? `Release ${name}` : "Release the global stop"}
      onClose={() => { lifetime.runIfCurrent(onClose); }}
      footer={
        released !== undefined ? (
          <Button variant="primary" onClick={() => { lifetime.runIfCurrent(onClose); }}>Close</Button>
        ) : (
          <>
            <Button variant="ghost" onClick={() => { lifetime.runIfCurrent(onClose); }}>Cancel</Button>
            <Button variant="primary" disabled={busy || reason.trim() === ""} onClick={() => { void submit(); }}>
              Release now
            </Button>
          </>
        )
      }
    >
      {released !== undefined ? (
        <div className="fort-stop__done">
          <Notice tone="info">{releasedText(agent, released)}</Notice>
          {agent === undefined && ownStops && <p className="fort-stop__note">Agents stopped individually stay stopped.</p>}
          {globalActive && <p className="fort-stop__note">A global stop still applies.</p>}
        </div>
      ) : (
        <>
          <p className="fort-stop__lead">
            {agent
              ? `Lifts the stop on ${name}. Warden lets its tool calls through again, as the policy allows. A global stop, if one is on, still applies.`
              : "Lifts the stop on all agents. Agents that were stopped individually stay stopped until each is released."}
          </p>
          <TextField label="Reason" hint={locked ? SENT : "stored in the ledger"} value={reason} onChange={locked ? ignore : setReason} maxLength={256} />
          {error && <Notice tone="error">{describe(error)}</Notice>}
        </>
      )}
    </Dialog>
  );
}
