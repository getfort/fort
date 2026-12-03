// Every screen of design/17 §2.4, with its sidebar entry and breadcrumbs. Each page lives in
// its own folder under src/pages/, owned by its page card (build-plan §6a).
import { type ComponentType, lazy, type LazyExoticComponent } from "react";

import type { Crumb, IconName } from "../design/index.js";

/** One route of the console. */
export interface ScreenRoute {
  readonly path: string;
  readonly label: string;
  /** The sidebar group; detail routes have none. */
  readonly group?: "operate" | "govern";
  readonly icon?: IconName;
  readonly hint?: string;
  /** Breadcrumbs after the environment name. */
  readonly crumbs: (params: Readonly<Record<string, string | undefined>>) => readonly Crumb[];
  readonly Page: LazyExoticComponent<ComponentType>;
}

const page = (load: () => Promise<{ default: ComponentType }>) => lazy(load);
const one = (label: string) => () => [{ label }];

/** The route table, in sidebar order. */
export const ROUTES: readonly ScreenRoute[] = [
  { path: "/", label: "Overview", group: "operate", icon: "overview", crumbs: one("Overview"), Page: page(() => import("../pages/overview/index.js")) },
  { path: "/agents", label: "Agents", group: "operate", icon: "agents", crumbs: one("Agents"), Page: page(() => import("../pages/agents/index.js")) },
  {
    path: "/agents/:project/:agent",
    label: "Agent",
    crumbs: (p) => [{ label: "Agents", to: "/agents" }, { label: p["project"] ?? "" }, { label: p["agent"] ?? "" }],
    Page: page(() => import("../pages/agent/index.js")),
  },
  { path: "/approvals", label: "Approvals", group: "operate", icon: "approvals", crumbs: one("Approvals"), Page: page(() => import("../pages/approvals/index.js")) },
  {
    path: "/approvals/:id",
    label: "Approval",
    crumbs: (p) => [{ label: "Approvals", to: "/approvals" }, { label: p["id"] ?? "" }],
    Page: page(() => import("../pages/approvals/index.js")),
  },
  { path: "/policy", label: "Policy", group: "operate", icon: "policy", crumbs: one("Policy"), Page: page(() => import("../pages/policy/index.js")) },
  { path: "/ledger", label: "Ledger", group: "operate", icon: "ledger", crumbs: one("Ledger"), Page: page(() => import("../pages/ledger/index.js")) },
  { path: "/tools", label: "Tools", group: "govern", icon: "tools", crumbs: one("Tools"), Page: page(() => import("../pages/tools/index.js")) },
  { path: "/projects", label: "Projects", group: "govern", icon: "projects", crumbs: one("Projects"), Page: page(() => import("../pages/projects/index.js")) },
  { path: "/providers", label: "Providers", group: "govern", icon: "providers", crumbs: one("Providers"), Page: page(() => import("../pages/providers/index.js")) },
  { path: "/access", label: "Access", group: "govern", icon: "access", hint: "roles & bindings", crumbs: one("Access"), Page: page(() => import("../pages/access/index.js")) },
  { path: "/system", label: "System", group: "govern", icon: "system", crumbs: one("System"), Page: page(() => import("../pages/system/index.js")) },
];
