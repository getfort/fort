import { useRef, useState } from "react";

import { useSessionLifetime, useClient } from "../../api/clients.js";
import { describe, type FortError, toFortError } from "../../api/errors.js";
import { Button, Dialog, Icon, Notice } from "../../design/index.js";
import { type Agent, AgentService, RestartMode } from "../../gen/fort/v1/agent_service_pb.js";
import { useDialogRequestId } from "../../shell/stop/requestId.js";

type Mode = RestartMode.RECREATE | RestartMode.IN_PLACE;

const TEXT: Record<Mode, { title: string; body: string; button: string }> = {
  [RestartMode.RECREATE]: {
    title: "Restart",
    body: "Fort replaces the sandbox with a new one at the next generation. The agent's in-memory state is lost; its policy and stops are unchanged.",
    button: "Restart now",
  },
  [RestartMode.IN_PLACE]: {
    title: "Restart in place",
    body: "Fort stops and starts the same sandbox. The generation stays the same; its policy and stops are unchanged.",
    button: "Restart in place now",
  },
};

/** "Restart" (recreate) with "Restart in place" under its chevron (agent.png). Each opens a
 *  confirmation without a reason, since `RestartAgentRequest` has none (design/17 §3.5); one
 *  `request_id` per opening (API-007). */
export function Restart({ agent }: { readonly agent: Agent }) {
  const [menu, setMenu] = useState(false);
  const [mode, setMode] = useState<Mode | undefined>();
  const open = (m: Mode) => {
    setMenu(false);
    setMode(m);
  };
  return (
    <span className="fort-split">
      <Button icon={<Icon name="system" />} onClick={() => { open(RestartMode.RECREATE); }}>Restart</Button>
      <Button aria-label="More restart options" aria-expanded={menu} onClick={() => { setMenu(!menu); }}>
        <Icon name="chevron" />
      </Button>
      {menu && (
        <span className="fort-split__menu" role="group" aria-label="Restart options">
          <Button variant="ghost" onClick={() => { open(RestartMode.RECREATE); }}>Restart (new sandbox)</Button>
          <Button variant="ghost" onClick={() => { open(RestartMode.IN_PLACE); }}>Restart in place</Button>
        </span>
      )}
      <RestartDialog agent={agent} mode={mode} onClose={() => { setMode(undefined); }} />
    </span>
  );
}

function RestartDialog({ agent, mode, onClose }: { readonly agent: Agent; readonly mode: Mode | undefined; readonly onClose: () => void }) {
  const requestId = useDialogRequestId(mode !== undefined);
  if (mode === undefined) return null;
  return <OpenRestartDialog key={requestId} agent={agent} mode={mode} requestId={requestId} onClose={onClose} />;
}

function OpenRestartDialog({ agent, mode, requestId, onClose }: { readonly agent: Agent; readonly mode: Mode; readonly requestId: string; readonly onClose: () => void }) {
  const lifetime = useSessionLifetime();
  const api = useClient(AgentService);
  const [busy, setBusy] = useState(false);
  const inFlight = useRef(false);
  const [error, setError] = useState<FortError | undefined>();
  const [done, setDone] = useState(false);
  const text = TEXT[mode];
  const submit = async () => {
    if (!lifetime.isCurrent() || inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    setError(undefined);
    try {
      await api.restartAgent({ agentId: agent.id, mode, requestId });
      if (lifetime.isCurrent()) setDone(true);
    } catch (e) {
      if (lifetime.isCurrent()) setError(toFortError(e));
    } finally {
      if (lifetime.isCurrent()) { inFlight.current = false; setBusy(false); }
    }
  };
  return (
    <Dialog
      open
      icon={<Icon name="system" size={22} />}
      eyebrow={`${agent.projectName}/${agent.name}`}
      title={`${text.title} ${agent.name}`}
      onClose={() => { lifetime.runIfCurrent(onClose); }}
      footer={
        done ? (
          <Button variant="primary" onClick={() => { lifetime.runIfCurrent(onClose); }}>Close</Button>
        ) : (
          <>
            <Button variant="ghost" onClick={() => { lifetime.runIfCurrent(onClose); }}>Cancel</Button>
            <Button variant="primary" disabled={busy} onClick={() => { void submit(); }}>{text.button}</Button>
          </>
        )
      }
    >
      {done ? <Notice tone="info">The restart has started. The agent's state updates here as it runs.</Notice> : <p className="fort-restart__lead">{text.body}</p>}
      {error && <Notice tone="error">{describe(error)}</Notice>}
    </Dialog>
  );
}
