// Controller creation belongs to effect activation: StrictMode never revives a disposed owner.
import { useEffect, useState, useSyncExternalStore } from "react";

import { Button, Notice } from "../design/index.js";
import { App, type RouterFactory } from "./App.js";
import { BannerContext, type BannerState, WARN_BEFORE_MS } from "./banner.js";
import { deadlineOf, emptySessionView, SessionController, type SessionControllerOptions, type SessionSnapshot } from "./sessionController.js";
import { SessionBanner } from "./SessionBanner.js";

export interface SessionGateProps extends Partial<SessionControllerOptions> {
  readonly routerFactory?: RouterFactory;
  readonly reloadDocument?: () => void;
}
const defaultFetch: typeof fetch = (input, init) => fetch(input, init);
const defaultRedirect = (url: string) => { location.assign(url); };
const reload = () => { location.reload(); };
function viewStore() {
  let state: SessionSnapshot = emptySessionView();
  const listeners = new Set<() => void>();
  return {
    getSnapshot: () => state,
    subscribe: (listener: () => void) => { listeners.add(listener); return () => { listeners.delete(listener); }; },
    publish: (next: SessionSnapshot) => { state = next; for (const listener of listeners) listener(); },
  };
}
export function SessionGate({ routerFactory, reloadDocument = reload, fetchFn = defaultFetch, now = Date.now, redirect = defaultRedirect }: SessionGateProps) {
  const [store] = useState(viewStore);
  const state = useSyncExternalStore(store.subscribe, store.getSnapshot);
  const [clock, setClock] = useState(now);
  useEffect(() => {
    const controller = new SessionController({ fetchFn, now, redirect });
    const publish = () => { store.publish(controller.getSnapshot()); };
    const unsubscribe = controller.subscribe(publish);
    publish();
    void controller.start();
    const recheck = () => { void controller.recheck(); };
    const visible = () => { if (document.visibilityState === "visible") recheck(); };
    window.addEventListener("focus", recheck);
    document.addEventListener("visibilitychange", visible);
    const timer = setInterval(() => { setClock(now()); void controller.tick(); }, 1000);
    return () => {
      unsubscribe(); controller.dispose(); clearInterval(timer);
      window.removeEventListener("focus", recheck);
      document.removeEventListener("visibilitychange", visible);
    };
  }, [store, fetchFn, now, redirect]);
  if (state.load !== "ok") {
    if (state.load === "blocked") return <div className="fort-gate"><BannerContext.Provider value={{ kind: "changed" }}><SessionBanner reloadDocument={reloadDocument} /></BannerContext.Provider></div>;
    if (state.load === "error") return <div className="fort-gate"><Notice tone="error">{state.error}</Notice><Button onClick={() => { reloadDocument(); }}>Retry</Button></div>;
    return <div className="fort-gate" aria-busy="true" />;
  }
  const deadline = deadlineOf(state.session);
  const banner: BannerState = deadline - clock <= WARN_BEFORE_MS && state.confirmedFor === deadline ? { kind: "expiring", msLeft: deadline - clock } : { kind: "none" };
  return <App key={state.viewKey} transport={state.transport} session={state.session} lifetime={state.lifetime} banner={banner} {...(routerFactory ? { routerFactory } : {})} />;
}
