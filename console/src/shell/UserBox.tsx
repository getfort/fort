import { PrincipalKind } from "../gen/fort/v1/common_pb.js";
import type { WhoAmIResponse } from "../gen/fort/v1/identity_service_pb.js";

function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  const letters = parts.length > 1 ? [parts[0], parts[parts.length - 1]] : [parts[0]];
  return letters.map((p) => (p ? Array.from(p)[0] ?? "" : "")).join("").toUpperCase();
}

/** Ends the console session (`POST /auth/logout`, with the session's CSRF token), then reloads
 *  to the root, which sends a signed-out browser to sign in. Fetch and `location` only. */
function signOut(csrfToken: string): void {
  void fetch("/auth/logout", { method: "POST", credentials: "same-origin", headers: { "x-fort-csrf": csrfToken } })
    .catch(() => undefined)
    .finally(() => { window.location.assign("/"); });
}

/** The signed-in person: name, subject, roles and the projects they apply to, then "Change
 *  password" (a local account only; a full-page visit to the console's own page) and "Sign out".
 *  All API text is rendered as text (CON-010). */
export function UserBox({
  who,
  fallbackName,
  csrfToken,
}: {
  readonly who: WhoAmIResponse | undefined;
  readonly fallbackName: string;
  readonly csrfToken?: string | undefined;
}) {
  const principal = who?.principal;
  const name = principal?.display !== undefined && principal.display !== "" ? principal.display : fallbackName;
  const subject = principal ? (principal.oidcSubject !== "" ? principal.oidcSubject : principal.name) : "";
  const bindings = who?.bindings ?? [];
  const roles = [...new Set(bindings.map((b) => b.role))];
  const scopes = [...new Set(bindings.map((b) => (b.scope === "global" ? "all projects" : b.scope.replace(/^project:/, ""))))];
  return (
    <div className="fort-user">
      <div className="fort-user__avatar" aria-hidden="true">
        {initials(name)}
      </div>
      <div className="fort-user__text">
        <div className="fort-user__name">{name}</div>
        {subject !== "" && <div className="fort-user__subject">{subject}</div>}
        {roles.length > 0 && <div className="fort-user__roles">{roles.join(" + ")}</div>}
        {scopes.length > 0 && <div className="fort-user__scopes">{scopes.join(", ")}</div>}
        {principal?.kind === PrincipalKind.LOCAL_USER && (
          <a className="fort-user__link" href="/auth/local/password">
            Change password
          </a>
        )}
        {csrfToken !== undefined && (
          <button type="button" className="fort-user__link" onClick={() => { signOut(csrfToken); }}>
            Sign out
          </button>
        )}
      </div>
    </div>
  );
}
