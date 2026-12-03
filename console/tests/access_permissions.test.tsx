// design/17 §2.4: every Access control is hidden without its permission (cosmetic; CON-009), and
// without identities:read the page says so instead of showing empty tables.
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { accessFort, dialog, expandAccount, openTab, renderAt } from "./support/access_fort.js";

const absent = (name: string) => { expect(screen.queryByRole("button", { name })).toBeNull(); };
const present = (name: string) => { expect(screen.getAllByRole("button", { name }).length).toBeGreaterThan(0); };

async function walk(): Promise<void> {
  await screen.findByText("Ben Ito");
}

describe("access_permissions", () => {
  it("without identities:read: the notice and no tabs", async () => {
    renderAt("/access", accessFort({ permissions: [] }));
    expect(await screen.findByText(/You can't view access/)).toBeDefined();
    expect(screen.getByText("identities:read")).toBeDefined();
    expect(screen.queryByRole("tablist")).toBeNull();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("read only: every table, no action", { timeout: 20_000 }, async () => {
    renderAt("/access", accessFort({ permissions: ["identities:read"] }));
    await walk();
    absent("Disable…");
    await openTab("Roles");
    await screen.findByText("triage");
    absent("New role…");
    absent("Edit…");
    await openTab("Bindings");
    await screen.findByText("Everywhere");
    absent("Grant a role…");
    absent("Remove…");
    await openTab("Service accounts");
    await expandAccount("deployer");
    await screen.findByText("fort_demo_abcdef");
    absent("New service account…");
    absent("Issue token…");
    absent("Revoke…");
    absent("Delete…");
    expect(screen.getByText("view access")).toBeDefined();
  });

  it("identities:manage adds principal, account and token actions only", { timeout: 20_000 }, async () => {
    renderAt("/access", accessFort({ permissions: ["identities:read", "identities:manage"] }));
    await walk();
    present("Disable…");
    await openTab("Roles");
    await screen.findByText("triage");
    absent("New role…");
    await openTab("Bindings");
    await screen.findByText("Everywhere");
    absent("Grant a role…");
    await openTab("Service accounts");
    await expandAccount("deployer");
    await screen.findByText("fort_demo_abcdef");
    present("New service account…");
    present("Issue token…");
    present("Revoke…");
    present("Delete…");
  });

  it("roles:manage adds role and binding actions only", { timeout: 20_000 }, async () => {
    renderAt("/access?tab=roles", accessFort({ permissions: ["identities:read", "roles:manage"] }));
    await screen.findByText("triage");
    present("New role…");
    present("Edit…");
    present("Delete…");
    await openTab("Bindings");
    await screen.findByText("Everywhere");
    present("Grant a role…");
    present("Remove…");
    await openTab("Principals");
    await walk();
    absent("Disable…");
    await openTab("Service accounts");
    await screen.findByText("deployer");
    absent("Issue token…");
  });

  it("reads WhoAmI again after a write: removing your own roles:manage binding hides its controls", { timeout: 20_000 }, async () => {
    let permissions = ["identities:read", "roles:manage"];
    let whoAmIs = 0;
    const transport = accessFort({
      identity: {
        whoAmI: () => {
          whoAmIs += 1;
          return {
            principal: { id: "usr_ada", display: "Ada Stone" },
            effectivePermissions: permissions.map((permission) => ({ permission, scope: "global" })),
          };
        },
        unbindRole: () => {
          permissions = ["identities:read"];
          return {};
        },
      },
    });
    renderAt("/access?tab=bindings", transport);
    fireEvent.click(await screen.findByRole("button", { name: "Remove…" }));
    const confirm = await dialog("Remove admin from Ada Stone");
    fireEvent.click(confirm.getByRole("button", { name: "Remove binding" }));
    await waitFor(() => { absent("Grant a role…"); });
    absent("Remove…");
    expect(whoAmIs).toBeGreaterThan(1);
    expect(screen.getByText("view access")).toBeDefined();
  });
});
