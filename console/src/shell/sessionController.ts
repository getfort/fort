// One document can adopt one server entry. A replacement requires the existing Reload flow.
import type { Transport } from "@connectrpc/connect";

import { createSessionLifetime, type EndCause, type SessionLifetime, untilAborted } from "../api/lifetime.js";
import { fetchSession, loginUrl, type Session } from "../api/session.js";
import { createFortTransport } from "../api/transport.js";
import { WARN_BEFORE_MS } from "./banner.js";

interface View {
  readonly error: string;
  readonly changed: boolean;
  readonly confirmedFor: number | null;
  readonly viewKey: number;
}
export type SessionSnapshot = View & (
  | { readonly load: "ok"; readonly session: Session; readonly transport: Transport; readonly lifetime: SessionLifetime }
  | { readonly load: "loading" | "error" | "blocked" | "signed_out"; readonly session: null; readonly transport: null; readonly lifetime: null }
);
export interface SessionControllerOptions {
  readonly fetchFn: typeof fetch;
  readonly now: () => number;
  readonly redirect: (url: string) => void;
}
export const emptySessionView = (): Extract<SessionSnapshot, { readonly session: null }> => ({ load: "loading", error: "", changed: false, confirmedFor: null, session: null, transport: null, lifetime: null, viewKey: 0 });
export function deadlineOf(session: Session): number { return Math.min(session.idleExpiresAtMs, session.expiresAtMs); }
let activation = 0;
const RETRY_AFTER_MS = 30_000;

export class SessionController {
  private snapshot: SessionSnapshot = emptySessionView();
  private readonly listeners = new Set<() => void>();
  private entry: { session: Session } | null = null;
  private epoch = 0;
  private terminal = false;
  private disposed = false;
  private idleWindowMs = 0;
  private confirming = false;
  private retryAfter = 0;
  private readAbort: AbortController | null = null;
  private inFlight: Promise<Session | null> | null = null;

  constructor(private readonly opts: SessionControllerOptions) {}
  readonly subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };
  readonly getSnapshot = (): SessionSnapshot => this.snapshot;
  async start(): Promise<void> { if (!this.terminal && this.snapshot.load !== "ok") await this.load(); }
  async recheck(): Promise<void> { if (!this.terminal) await this.load(); }

  /** Close sends/callbacks synchronously before publishing the session-free view. */
  invalidate(cause: EndCause): void {
    if (this.terminal) return;
    this.terminal = true;
    this.snapshot.lifetime?.invalidate(cause);
    this.epoch += 1;
    this.readAbort?.abort();
    this.readAbort = null;
    this.inFlight = null;
    this.entry = null;
    this.idleWindowMs = 0;
    this.confirming = false;
    this.retryAfter = 0;
    this.publish({ ...emptySessionView(), load: cause === "signed_out" || cause === "expired" ? "signed_out" : "blocked", changed: true });
    if (!this.disposed && (cause === "signed_out" || cause === "expired")) this.opts.redirect(loginUrl(location.pathname + location.search));
  }
  dispose(): void {
    this.disposed = true;
    this.invalidate("dispose");
    this.listeners.clear();
  }
  async tick(): Promise<void> {
    const state = this.snapshot;
    const now = this.opts.now();
    if (state.load !== "ok" || this.confirming || now < this.retryAfter) return;
    const deadline = deadlineOf(state.session);
    if (deadline - now > WARN_BEFORE_MS || state.confirmedFor === deadline) return;
    this.confirming = true;
    const epoch = this.epoch;
    const fresh = await this.load();
    if (epoch !== this.epoch || this.terminal) return;
    this.confirming = false;
    if (fresh === null) this.retryAfter = this.opts.now() + RETRY_AFTER_MS;
    else if (this.snapshot.load === "ok") this.publish({ ...this.snapshot, confirmedFor: deadlineOf(fresh) });
  }
  private activity(life: SessionLifetime): void {
    const state = this.snapshot;
    if (state.load !== "ok" || state.lifetime !== life || !life.isCurrent() || this.entry === null) return;
    const session = { ...state.session, idleExpiresAtMs: Math.min(this.opts.now() + this.idleWindowMs, state.session.expiresAtMs) };
    this.entry.session = session;
    this.publish({ ...state, session });
  }
  private load(): Promise<Session | null> {
    if (this.terminal) return Promise.resolve(null);
    if (this.inFlight !== null) return this.inFlight;
    const epoch = this.epoch;
    const abort = new AbortController();
    this.readAbort = abort;
    const pending: Promise<Session | null> = this.read(epoch, abort.signal).finally(() => {
      if (this.inFlight === pending) { this.inFlight = null; this.readAbort = null; }
    });
    this.inFlight = pending;
    return pending;
  }
  private async read(epoch: number, signal: AbortSignal): Promise<Session | null> {
    let result;
    try { result = await untilAborted(fetchSession(this.opts.fetchFn, location.hostname, signal), signal); }
    catch { return null; }
    if (this.terminal || epoch !== this.epoch) return null;
    if (result.kind === "signed_out") { this.invalidate("signed_out"); return null; }
    if (result.kind === "invalid") { this.invalidate("invalid"); return null; }
    if (result.kind === "error") {
      if (this.snapshot.load !== "ok") this.publish({ ...emptySessionView(), load: "error", error: result.message });
      return null;
    }
    const session = result.session;
    const state = this.snapshot;
    if (state.load === "ok" && state.session.sessionGeneration !== session.sessionGeneration) {
      this.invalidate("replacement");
      return null;
    }
    this.idleWindowMs = Math.max(this.idleWindowMs, session.idleExpiresAtMs - this.opts.now());
    if (state.load === "ok" && this.entry !== null) {
      this.entry.session = session;
      this.publish({ ...state, session });
    } else {
      const entry = { session };
      const lifetime = createSessionLifetime(session.sessionGeneration);
      this.entry = entry;
      const transport = createFortTransport({
        lifetime, getSession: () => entry.session,
        reloadSession: async () => { lifetime.assertCurrent(); const next = await this.load(); lifetime.assertCurrent(); return next; },
        invalidate: (cause) => { if (lifetime.isCurrent()) this.invalidate(cause); },
        onActivity: () => { this.activity(lifetime); },
      }, this.opts.fetchFn);
      this.publish({ ...emptySessionView(), load: "ok", session, transport, lifetime, viewKey: ++activation });
    }
    return session;
  }
  private publish(snapshot: SessionSnapshot): void {
    this.snapshot = snapshot;
    for (const listener of this.listeners) listener();
  }
}
