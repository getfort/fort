// Access (design/17 §2.4; design/05 §2.4–§2.12): principals, roles, bindings, and service
// accounts with their tokens. Every control is hidden without its permission; the server decides.
import "../agents/agents.css";
import "./access.css";

import { useLocation, useNavigate } from "react-router";

import { Icon, MonoId, Notice, Pill } from "../../design/index.js";
import type { WhoAmIResponse } from "../../gen/fort/v1/identity_service_pb.js";
import { Bindings } from "./Bindings.js";
import { type AccessPerms, useAccessPerms } from "./perm.js";
import { Principals } from "./Principals.js";
import { Roles } from "./Roles.js";
import { ServiceAccounts } from "./ServiceAccounts.js";
import { RefreshProvider } from "./useAction.js";

const TABS = [
  ["principals", "Principals"],
  ["roles", "Roles"],
  ["bindings", "Bindings"],
  ["accounts", "Service accounts"],
] as const;
type Tab = (typeof TABS)[number][0];

/** "You are": the signed-in person, their bindings and what they can do here. */
function YouAre({ who, perms }: { readonly who: WhoAmIResponse | undefined; readonly perms: AccessPerms }) {
  const p = who?.principal;
  const can = [
    perms.canRead && "view access",
    perms.canManage && "manage identities and tokens",
    perms.canRoles && "manage roles and bindings",
  ].filter((x): x is string => typeof x === "string");
  return (
    <section className="access-you" aria-label="You are">
      <span className="access-you__icon" aria-hidden="true"><Icon name="user" /></span>
      <div className="access-you__who">
        <div className="access-you__label">You are</div>
        <div className="access-you__name">{p !== undefined && p.display !== "" ? p.display : "…"}</div>
        {p !== undefined && p.oidcSubject !== "" && <MonoId value={p.oidcSubject} />}
      </div>
      <div className="access-you__cell">
        <div className="access-you__label">Roles</div>
        <div className="access-you__pills">
          {(who?.bindings ?? []).map((b) => (
            <Pill key={b.id} tone={b.role === "admin" ? "brand" : "neutral"} dot="none" mono>
              {`${b.role} · ${b.scope === "global" ? "everywhere" : b.scope}`}
            </Pill>
          ))}
          {who !== undefined && who.bindings.length === 0 && <span className="access-muted">No direct bindings</span>}
        </div>
      </div>
      <div className="access-you__cell">
        <div className="access-you__label">On this page you can</div>
        <div className="access-you__can">{can.length > 0 ? can.join(" · ") : "nothing yet"}</div>
      </div>
    </section>
  );
}

/** Access (design/17 §2.4). One refresh key covers `WhoAmI` and every table. */
export default function AccessPage() {
  return (
    <RefreshProvider>
      <AccessBody />
    </RefreshProvider>
  );
}

function AccessBody() {
  const perms = useAccessPerms();
  // The tab is kept in the URL (`?tab=`). Read through the location, not useSearchParams, whose
  // bundled polyfill hint is an absolute URL the dist scan refuses (CON-005).
  const location = useLocation();
  const navigate = useNavigate();
  const params = new URLSearchParams(location.search);
  const tab: Tab = TABS.find(([id]) => id === params.get("tab"))?.[0] ?? "principals";
  const select = (id: Tab) => {
    params.set("tab", id);
    void navigate({ search: `?${params.toString()}` }, { replace: true });
  };

  return (
    <div className="fort-page access">
      <header className="fort-page-head">
        <div>
          <div className="access-eyebrow">Govern · identity and RBAC</div>
          <h1>Access</h1>
          <p className="fort-page-head__sub">Who can do what in Fort: people, service accounts, roles and where they apply.</p>
        </div>
      </header>
      <YouAre who={perms.who} perms={perms} />
      {perms.failed && <Notice tone="error">Fort couldn&apos;t say who you are. Reload the page.</Notice>}
      {perms.loaded && !perms.canRead && (
        <Notice tone="warn" icon={<Icon name="lock" />}>
          You can&apos;t view access. Ask an admin for <MonoId value="identities:read" tone="chip" />.
        </Notice>
      )}
      {perms.canRead && (
        <>
          <div className="access-tabs" role="tablist" aria-label="Access">
            {TABS.map(([id, label]) => (
              <button
                key={id}
                type="button"
                role="tab"
                id={`access-tab-${id}`}
                aria-selected={tab === id}
                aria-controls="access-panel"
                className={`access-tab${tab === id ? " access-tab--on" : ""}`}
                onClick={() => { select(id); }}
              >
                {label}
              </button>
            ))}
          </div>
          <div role="tabpanel" id="access-panel" aria-labelledby={`access-tab-${tab}`}>
            {tab === "principals" && <Principals canManage={perms.canManage} />}
            {tab === "roles" && <Roles canRoles={perms.canRoles} />}
            {tab === "bindings" && <Bindings canRoles={perms.canRoles} />}
            {tab === "accounts" && <ServiceAccounts canManage={perms.canManage} />}
          </div>
        </>
      )}
      <p className="access-foot">
        Slack accounts are linked from the CLI: run <code>fort identity slack link</code> and send the code to the Fort app in
        Slack.
      </p>
    </div>
  );
}
