// The browser session (design/17 §2.2): `GET /auth/session` gives the signed-in person, the
// session's deadlines, the CSRF token for API calls, and the environment name (owner Q1 (a)).

declare const generationBrand: unique symbol;
export type SessionGeneration = string & { readonly [generationBrand]: true };
/** Canonical server-created noncredential equality metadata. */
export function parseSessionGeneration(value: unknown): SessionGeneration | undefined {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value) ? value as SessionGeneration : undefined;
}

/** The session as the console uses it. */
export interface Session {
  readonly sessionGeneration: SessionGeneration;
  readonly principalDisplay: string;
  readonly expiresAtMs: number;
  readonly idleExpiresAtMs: number;
  readonly csrfToken: string;
  /** `console.environment_name`; the page's host name until fortd returns it. */
  readonly environmentName: string;
}

/** What loading the session gave. */
export type SessionResult =
  | { readonly kind: "ok"; readonly session: Session }
  | { readonly kind: "signed_out" }
  | { readonly kind: "error"; readonly message: string }
  | { readonly kind: "invalid"; readonly message: string };

const SESSION_URL = "/auth/session";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function finiteNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

/** Parses the `/auth/session` body. A missing or mistyped field is an error, never a default,
 *  except `environment_name`, which falls back to `hostname`. */
export function parseSession(body: unknown, hostname: string): Session | undefined {
  if (!isRecord(body)) return undefined;
  const generation = parseSessionGeneration(body["session_generation"]);
  if (generation === undefined) return undefined;
  const display = body["principal_display"];
  const csrf = body["csrf_token"];
  const expires = finiteNumber(body["expires_at_ms"]);
  const idle = finiteNumber(body["idle_expires_at_ms"]);
  const env = body["environment_name"];
  if (typeof display !== "string" || typeof csrf !== "string" || csrf === "") return undefined;
  if (expires === undefined || idle === undefined) return undefined;
  return {
    sessionGeneration: generation,
    principalDisplay: display,
    expiresAtMs: expires,
    idleExpiresAtMs: idle,
    csrfToken: csrf,
    environmentName: typeof env === "string" && env !== "" ? env : hostname,
  };
}

/** Loads the session. 401 means signed out; anything else unexpected is an error. */
export async function fetchSession(
  fetchFn: typeof fetch = fetch,
  hostname: string = location.hostname,
  signal?: AbortSignal,
): Promise<SessionResult> {
  let response: Response;
  try {
    response = await fetchFn(SESSION_URL, {
      credentials: "same-origin",
      headers: { accept: "application/json" },
      cache: "no-store",
      ...(signal ? { signal } : {}),
    });
  } catch {
    return { kind: "error", message: "Fort could not be reached." };
  }
  if (response.status === 401) return { kind: "signed_out" };
  if (!response.ok) return { kind: "error", message: `Fort answered ${response.status}.` };
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    return { kind: "invalid", message: "Fort sent a session the console could not read." };
  }
  const session = parseSession(body, hostname);
  return session
    ? { kind: "ok", session }
    : { kind: "invalid", message: "Fort sent a session the console could not read." };
}

/** The sign-in URL that returns to `path` (design/17 §2.2: a same-origin path). */
export function loginUrl(path: string): string {
  const safe = path.startsWith("/") && !path.startsWith("//") ? path : "/";
  return `/auth/login?return=${encodeURIComponent(safe)}`;
}
