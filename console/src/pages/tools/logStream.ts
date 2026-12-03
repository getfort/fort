// One log request owns one buffer. Confirmation precedes decoding; stale lifetimes cannot publish.
import type { Client } from "@connectrpc/connect";
import { useEffect, useMemo, useRef, useState } from "react";

import { type FortError, toFortError } from "../../api/errors.js";
import type { ToolService } from "../../gen/fort/v1/tool_service_pb.js";
import { LogBuffer } from "./logText.js";

export type LogMode = "live" | "startup";
type Status = "reading" | "stopped" | "complete" | "cancelled" | "unavailable";
interface Owner { readonly client: Client<typeof ToolService>; readonly serverId: string; readonly mode: LogMode }
interface State {
  readonly owner: Owner;
  readonly lines: readonly string[];
  readonly status: Status;
  readonly error: FortError | undefined;
  readonly notice: string | undefined;
}
interface Request { readonly owner: Owner; readonly abort: AbortController }
interface Control { readonly owner: Owner; readonly paused: boolean; readonly serial: number }
class Unconfirmed extends Error {}

const initial = (owner: Owner): State => ({ owner, lines: [], status: "reading", error: undefined, notice: undefined });

/** Page-local request lifecycle; the actual client object is part of ownership. */
export function useToolLogStream(client: Client<typeof ToolService>, serverId: string, mode: LogMode) {
  const owner = useMemo<Owner>(() => ({ client, serverId, mode }), [client, serverId, mode]);
  const [state, setState] = useState<State | undefined>(undefined);
  const [control, setControl] = useState<Control | undefined>(undefined);
  const active = useRef<Request | undefined>(undefined);
  const paused = control?.owner === owner && control.paused;

  useEffect(() => {
    if (paused) return;
    const request: Request = { owner, abort: new AbortController() };
    active.current = request;
    const current = () => active.current === request && !request.abort.signal.aborted;
    setState((previous) => ({ ...initial(owner), lines: mode === "live" && previous?.owner === owner ? previous.lines : [] }));
    const buffer = new LogBuffer();
    void (async () => {
      let confirmedChunks = 0;
      try {
        const messages = client.getToolLogs(
          { toolServerId: serverId, follow: mode === "live", tailLines: 200, ...(mode === "startup" ? { failedStartup: true } : {}) },
          { signal: request.abort.signal },
        );
        for await (const response of messages) {
          if (!current()) return;
          if (response.failedStartup !== (mode === "startup")) throw new Unconfirmed();
          if (response.part.case === "heartbeat") continue;
          if (response.part.case !== "chunk") throw new Unconfirmed();
          confirmedChunks++;
          buffer.push(response.part.value);
          if (mode === "live") setState({ ...initial(owner), lines: buffer.snapshot() });
        }
        if (!current()) return;
        if (mode === "startup") {
          if (confirmedChunks === 0) throw new Unconfirmed();
          setState({ ...initial(owner), status: "complete", lines: buffer.snapshot() });
        } else {
          setState((previous) => ({ ...initial(owner), status: "stopped", lines: previous?.owner === owner ? previous.lines : [] }));
        }
      } catch (error) {
        if (!current()) return;
        // The pinned promise client does not forward iterator.return; close the RPC explicitly.
        active.current = undefined;
        request.abort.abort();
        const notice = error instanceof Unconfirmed
          ? mode === "startup" ? "Startup output unavailable: the server did not confirm the selected capture." : "Log output unavailable: the server returned another log selection."
          : undefined;
        setState((previous) => ({
          ...initial(owner), status: "unavailable",
          lines: mode === "live" && !(error instanceof Unconfirmed) && previous?.owner === owner ? previous.lines : [],
          notice, error: notice === undefined ? toFortError(error) : undefined,
        }));
      }
    })();
    return () => {
      if (active.current === request) active.current = undefined;
      request.abort.abort();
    };
  }, [client, serverId, mode, owner, control, paused]);

  // Stop/retry invalidates synchronously, before a deferred generator can resolve or an effect runs.
  const invalidate = () => {
    const request = active.current;
    if (request?.owner !== owner) return;
    active.current = undefined;
    request.abort.abort();
  };
  const stop = () => {
    invalidate();
    setControl({ owner, paused: true, serial: (control?.serial ?? 0) + 1 });
    setState((previous) => ({
      ...initial(owner), status: mode === "startup" ? "cancelled" : "stopped",
      lines: mode === "live" && previous?.owner === owner ? previous.lines : [],
    }));
  };
  const restart = () => {
    invalidate();
    setState((previous) => ({ ...initial(owner), lines: mode === "live" && previous?.owner === owner ? previous.lines : [] }));
    setControl({ owner, paused: false, serial: (control?.serial ?? 0) + 1 });
  };
  // Mask old state during the render that changes identity, before effect cleanup/installation.
  return { ...(state?.owner === owner ? state : initial(owner)), stop, restart };
}
