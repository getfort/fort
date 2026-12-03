// How pages get API clients and the session: from React context, so tests and the demo swap in
// a fake transport. Pages never build a transport themselves.
import type { DescService } from "@bufbuild/protobuf";
import { type Client, createClient, type Transport } from "@connectrpc/connect";
import { createContext, type ReactNode, useContext, useMemo } from "react";

import { type SessionLifetime } from "./lifetime.js";
import { bindLifetime } from "./transport.js";
import { parseSessionGeneration } from "./session.js";
import type { Session } from "./session.js";

const TransportContext = createContext<Transport | null>(null);
const LifetimeContext = createContext<SessionLifetime | null>(null);
const SessionContext = createContext<Session | null>(null);

/** Provides the transport and the session to everything below it. */
export function ClientsProvider(props: {
  readonly transport: Transport;
  readonly session: Session;
  readonly lifetime: SessionLifetime;
  readonly children: ReactNode;
}) {
  const bound = useMemo(() => bindLifetime(props.transport, props.lifetime), [props.transport, props.lifetime]);
  if (parseSessionGeneration(props.session.sessionGeneration) === undefined || props.session.sessionGeneration !== props.lifetime.generation) {
    throw new Error("Invalid session lifetime");
  }
  return (
    <LifetimeContext.Provider value={props.lifetime}>
      <TransportContext.Provider value={bound}>
        <SessionContext.Provider value={props.session}>{props.children}</SessionContext.Provider>
      </TransportContext.Provider>
    </LifetimeContext.Provider>
  );
}

/** A typed client for `service`. */
export function useClient<S extends DescService>(service: S): Client<S> {
  const transport = useContext(TransportContext);
  if (transport === null) throw new Error("useClient outside ClientsProvider");
  return useMemo(() => createClient(service, transport), [service, transport]);
}

/** The current session. */
export function useSession(): Session {
  const session = useContext(SessionContext);
  if (session === null) throw new Error("useSession outside ClientsProvider");
  return session;
}

/** The terminal fence captured by this subtree's clients and action continuations. */
export function useSessionLifetime(): SessionLifetime {
  const lifetime = useContext(LifetimeContext);
  if (lifetime === null) throw new Error("useSessionLifetime outside ClientsProvider");
  return lifetime;
}
