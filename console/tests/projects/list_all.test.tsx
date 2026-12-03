// Every list follows next_page_token (design/06 §2): rows from every page appear, each request
// carries the previous token, and past a 25-page batch "Load more" reaches the rest.
import { Code, ConnectError } from "@connectrpc/connect";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";

import ProjectsPage from "../../src/pages/projects/index.js";
import ProvidersPage from "../../src/pages/providers/index.js";
import ToolsPage from "../../src/pages/tools/index.js";
import { listAll, usePagedList } from "../../src/pages/projects/listAll.js";
import { fakeFortd, project, provider, renderAt, toolServer } from "./support.js";

/** Splits `rows` into pages of `size`, with tokens "p1", "p2", … */
function paged<T>(rows: readonly T[], size: number, tokens: string[]) {
  return (token: string) => {
    tokens.push(token);
    const at = token === "" ? 0 : Number(token.slice(1)) * size;
    const items = rows.slice(at, at + size);
    const next = at + size < rows.length ? `p${String(at / size + 1)}` : "";
    return { items, next };
  };
}

describe("pagination", () => {
  it("reads every page of projects, tool servers and providers", async () => {
    const tokens: string[] = [];
    const projects = ["a", "b", "c"].map((n) => project(n));
    const servers = ["s1", "s2", "s3"].map((n) => toolServer(n));
    const providers = ["v1", "v2", "v3"].map((n) => provider(n));
    const pp = paged(projects, 1, tokens);
    const sp = paged(servers, 1, tokens);
    const vp = paged(providers, 1, tokens);
    const { transport } = fakeFortd({
      projectImpl: { listProjects: (req) => { const r = pp(req.pageToken); return { projects: [...r.items], nextPageToken: r.next }; } },
      tools: { listToolServers: (req) => { const r = sp(req.pageToken); return { toolServers: [...r.items], nextPageToken: r.next }; } },
      providerImpl: { listProviders: (req) => { const r = vp(req.pageToken); return { providers: [...r.items], nextPageToken: r.next }; } },
    });
    const one = renderAt("/projects", "/projects", ProjectsPage, transport);
    for (const n of ["a", "b", "c"]) await within(await screen.findByRole("table", { name: "Projects" })).findByText(n);
    one.unmount();
    const two = renderAt("/tools", "/tools", ToolsPage, transport);
    for (const n of ["s1", "s2", "s3"]) await within(await screen.findByRole("table", { name: "Tool servers" })).findByText(n);
    two.unmount();
    renderAt("/providers", "/providers", ProvidersPage, transport);
    for (const n of ["v1", "v2", "v3"]) await within(await screen.findByRole("table", { name: "Providers" })).findByText(n);
    expect(tokens.filter((t) => t === "p1").length).toBeGreaterThanOrEqual(3);
    expect(tokens.filter((t) => t === "p2").length).toBeGreaterThanOrEqual(3);
  });

  it("stops after a 25-page batch and Load more reaches the rows past it", async () => {
    const tokens: string[] = [];
    const projects = Array.from({ length: 27 }, (_, i) => project(`p${String(i).padStart(2, "0")}`));
    const pp = paged(projects, 1, tokens);
    const { transport } = fakeFortd({
      projects,
      projectImpl: { listProjects: (req) => { const r = pp(req.pageToken); return { projects: [...r.items], nextPageToken: r.next }; } },
    });
    renderAt("/projects", "/projects", ProjectsPage, transport);
    const table = await screen.findByRole("table", { name: "Projects" });
    await within(table).findByText("p24");
    expect(within(table).queryByText("p25")).toBeNull();
    expect(screen.getByText("Showing 25 projects so far.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    fireEvent.click(await within(table).findByText("p26"));
    expect(await screen.findByRole("region", { name: "Project p26" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Load more" })).toBeNull();
  });

  it.each([
    ["/tools", ToolsPage, "Tool servers"],
    ["/providers", ProvidersPage, "Providers"],
  ] as const)("%s: More projects reaches projects past the first batch, in the filter and the names", async (path, Page, table) => {
    const projects = Array.from({ length: 27 }, (_, i) => project(`p${String(i).padStart(2, "0")}`));
    const pp = paged(projects, 1, []);
    const { transport } = fakeFortd({
      projects,
      projectImpl: { listProjects: (req) => { const r = pp(req.pageToken); return { projects: [...r.items], nextPageToken: r.next }; } },
      servers: [toolServer("late", { projectId: "prj_p26" })],
      providers: [provider("late", { project: "prj_p26" })],
    });
    renderAt(path, path, Page, transport);
    const filter = await screen.findByRole("combobox", { name: "Project" });
    await within(filter).findByRole("option", { name: "p24" });
    expect(within(filter).queryByRole("option", { name: "p26" })).toBeNull();
    // Before the rest of the projects load, the row shows the raw id.
    const rows = screen.getByRole("table", { name: table });
    await within(rows).findByText("prj_p26 /");
    fireEvent.click(screen.getByRole("button", { name: "More projects" }));
    expect(await within(filter).findByRole("option", { name: "p26" })).toBeTruthy();
    expect(await within(rows).findByText("p26 /")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "More projects" })).toBeNull();
  });

  it("a refresh that aborts Load more leaves Load more usable, even at the same token", async () => {
    // 26 rows, one per page; the continuation from "25" hangs until aborted the first time.
    let hang = true;
    const fetchPage = async (token: string, signal: AbortSignal) => {
      const at = token === "" ? 0 : Number(token);
      if (at === 25 && hang) {
        hang = false;
        await new Promise<void>((resolve) => { signal.addEventListener("abort", () => { resolve(); }, { once: true }); });
      }
      return { items: [at], next: at + 1 < 26 ? String(at + 1) : "" };
    };
    function Harness() {
      const [refresh, setRefresh] = useState(0);
      const list = usePagedList("k", fetchPage, refresh);
      return (
        <div>
          <span>{`rows ${String(list.rows?.length ?? 0)}`}</span>
          <button type="button" disabled={list.loading} onClick={list.loadMore}>more</button>
          <button type="button" onClick={() => { setRefresh((r) => r + 1); }}>refresh</button>
        </div>
      );
    }
    render(<Harness />);
    await screen.findByText("rows 25");
    fireEvent.click(screen.getByRole("button", { name: "more" }));
    fireEvent.click(screen.getByRole("button", { name: "refresh" }));
    // Let the refreshed first batch (25 pages) land before continuing.
    await new Promise((resolve) => setTimeout(resolve, 50));
    const more = screen.getByRole("button", { name: "more" });
    await vi.waitFor(() => { expect(more.hasAttribute("disabled")).toBe(false); });
    fireEvent.click(more);
    expect(await screen.findByText("rows 26")).toBeTruthy();
  });

  it("a failed Load more's error clears when a retry succeeds", async () => {
    let fail = true;
    const { transport } = fakeFortd({
      projects: Array.from({ length: 27 }, (_, i) => project(`q${String(i).padStart(2, "0")}`)),
      projectImpl: {
        listProjects: (req) => {
          const at = req.pageToken === "" ? 0 : Number(req.pageToken);
          if (at === 25 && fail) {
            fail = false;
            throw new ConnectError("down", Code.Unavailable);
          }
          return { projects: [project(`q${String(at).padStart(2, "0")}`)], nextPageToken: at + 1 < 27 ? String(at + 1) : "" };
        },
      },
    });
    renderAt("/projects", "/projects", ProjectsPage, transport);
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
    await within(await screen.findByRole("table", { name: "Projects" })).findByText("q26");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("listAll continues from a kept token", async () => {
    const tokens: string[] = [];
    const fetch = paged([1, 2, 3, 4, 5], 2, tokens);
    const first = await listAll((t) => Promise.resolve(fetch(t)), new AbortController().signal, "", 1);
    expect(first).toEqual({ items: [1, 2], next: "p1" });
    const rest = await listAll((t) => Promise.resolve(fetch(t)), new AbortController().signal, first.next);
    expect(rest).toEqual({ items: [3, 4, 5], next: "" });
  });
});
