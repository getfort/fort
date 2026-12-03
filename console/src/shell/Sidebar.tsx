import { NavLink } from "react-router";

import { useClient, useSession } from "../api/clients.js";
import { useRpc } from "../api/useRpc.js";
import { Badge, FortMark, Icon } from "../design/index.js";
import { ApprovalService } from "../gen/fort/v1/approval_service_pb.js";
import { IdentityService } from "../gen/fort/v1/identity_service_pb.js";
import { SystemService } from "../gen/fort/v1/system_service_pb.js";
import { ROUTES } from "./routes.js";
import { UserBox } from "./UserBox.js";

const GROUPS = [
  ["operate", "Operate"],
  ["govern", "Govern"],
] as const;

/** The fixed left navigation (design/17 §2.6). */
export function Sidebar() {
  const session = useSession();
  const system = useClient(SystemService);
  const identity = useClient(IdentityService);
  const approvals = useClient(ApprovalService);
  const health = useRpc("health", (signal) => system.health({}, { signal }));
  const who = useRpc("whoami", (signal) => identity.whoAmI({}, { signal }));
  const pending = useRpc("pending", (signal) => approvals.listApprovals({ pageSize: 100 }, { signal }));

  return (
    <aside className="fort-sidebar">
      <div className="fort-sidebar__brand">
        <FortMark />
        <div>
          <div className="fort-sidebar__name">Fort</div>
          <div className="fort-sidebar__tag">Operator console</div>
        </div>
      </div>
      <div className="fort-sidebar__env">
        <span className="fort-sidebar__env-dot" aria-hidden="true" />
        <div>
          <div className="fort-sidebar__env-label">Environment</div>
          <div className="fort-sidebar__env-name">{session.environmentName}</div>
        </div>
      </div>
      <nav aria-label="Console" className="fort-nav">
        {GROUPS.map(([group, title]) => (
          <div key={group} className="fort-nav__group">
            <div className="fort-nav__title">{title}</div>
            {ROUTES.filter((r) => r.group === group).map((r) => (
              <NavLink key={r.path} to={r.path} end={r.path === "/"} className="fort-nav__item">
                {r.icon !== undefined && <Icon name={r.icon} />}
                <span>{r.label}</span>
                {r.hint !== undefined && <span className="fort-nav__hint">{r.hint}</span>}
                {r.path === "/approvals" && (
                  <Badge count={pending.data?.approvals.length ?? 0} label="pending approvals" />
                )}
              </NavLink>
            ))}
          </div>
        ))}
      </nav>
      <div className="fort-sidebar__foot">
        <span>{health.data ? `fortd ${health.data.version}` : "fortd"}</span>
      </div>
      <UserBox who={who.data} fallbackName={session.principalDisplay} csrfToken={session.csrfToken} />
    </aside>
  );
}
