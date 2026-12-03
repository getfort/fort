// The Projects page: the list, the detail from ?project=, its links; and the Tools page falling
// back to project ids when ListProjects is refused (coordinator decision 2a).
import { Code, ConnectError } from "@connectrpc/connect";
import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import ProjectsPage from "../../src/pages/projects/index.js";
import ToolsPage from "../../src/pages/tools/index.js";
import { fakeFortd, project, renderAt } from "./support.js";

describe("projects page", () => {
  it("lists projects and opens one", async () => {
    const { transport } = fakeFortd({ projects: [project("ops"), project("billing", { agentCount: 5 })] });
    renderAt("/projects", "/projects", ProjectsPage, transport);
    const table = await screen.findByRole("table", { name: "Projects" });
    fireEvent.click(await within(table).findByText("billing"));
    const detail = await screen.findByRole("region", { name: "Project billing" });
    expect(within(detail).getByText("fort-billing")).toBeTruthy();
    expect(within(detail).getByRole("link", { name: "Tool servers and secrets" }).getAttribute("href")).toBe("/tools?project=prj_billing");
    expect(within(detail).getByRole("link", { name: "Providers" }).getAttribute("href")).toBe("/providers?project=prj_billing");
  });

  it("the Tools page shows project ids without projects:read", async () => {
    const { transport } = fakeFortd({
      projectImpl: {
        listProjects: () => {
          throw new ConnectError("denied", Code.PermissionDenied);
        },
      },
    });
    renderAt("/tools", "/tools?server=ts_ops", ToolsPage, transport);
    expect(await screen.findByRole("region", { name: "Tool server prj_ops/ops" })).toBeTruthy();
  });
});
