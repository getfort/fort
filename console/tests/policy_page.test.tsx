import { lifetime } from "./support/session_fortd.js";
// The Policy page (design/17 §3.6, §4) against a fake transport: apply's request id (API-007),
// the missing permissions of a refused apply (RBAC-005), text-only rendering (CON-010), the
// failure messages, and owner decision 1(a) on PR #176 (list every file before sending).
import { create } from "@bufbuild/protobuf";
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { ClientsProvider } from "../src/api/clients.js";
import { fakeTransport } from "../src/api/fake.js";
import { demoSeed } from "../src/demo/seed.js";
import { DiagnosticSeverity, ErrorCode, ErrorDetailSchema } from "../src/gen/fort/v1/common_pb.js";
import { IdentityService } from "../src/gen/fort/v1/identity_service_pb.js";
import { BundleFormat, ChangeKind, PolicyService, RuntimeEffect } from "../src/gen/fort/v1/policy_service_pb.js";
import Page from "../src/pages/policy/index.js";
import { writeTar } from "../src/policy/tar.js";

const seed = demoSeed(new Date("2026-11-03T12:06:00Z"));
const ACTIVE = `sha256:${"a".repeat(64)}`;
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

type Handlers = Partial<ServiceImpl<typeof PolicyService>>;

function fail(code: Code, detail: Parameters<typeof create<typeof ErrorDetailSchema>>[1]) {
  return new ConnectError("refused", code, undefined, [{ desc: ErrorDetailSchema, value: create(ErrorDetailSchema, detail) }]);
}

/** A policy service that accepts everything; tests override what they exercise. */
function handlers(over: Handlers = {}): Handlers {
  return {
    getActiveBundle: () => ({ bundleHash: ACTIVE, engineId: "cedar@4.14.0", projectCount: 1 }),
    validateBundle: () => ({ ok: true, bundleHash: `sha256:${"b".repeat(64)}` }),
    diffBundle: (req) => ({
      activeBundleHash: ACTIVE,
      // A different candidate has a different hash, as on the server.
      bundleHash: `sha256:${String((req.bundle?.archive ?? new Uint8Array()).reduce((n: number, b: number) => n + b, 0)).padStart(64, "b")}`,
      diff: { agents: [{ kind: ChangeKind.CHANGED, project: "p", name: "a", sections: ["rules"], effect: RuntimeEffect.NONE }] },
    }),
    ...over,
  };
}

function renderPage(policy: Handlers, permissions = [{ permission: "policy:apply", scope: "global" }]) {
  const transport = fakeTransport((router) => {
    router.service(PolicyService, policy);
    router.service(IdentityService, { whoAmI: () => ({ principal: { display: "Test" }, effectivePermissions: permissions }) });
  });
  return render(
    <ClientsProvider transport={transport} session={seed.session} lifetime={lifetime(seed.session)}>
      <Page />
    </ClientsProvider>,
  );
}

/** Files as the browser's folder picker gives them: each named after the picked folder. */
function folder(name: string, files: Record<string, string>): File[] {
  return Object.entries(files).map(([path, text]) => {
    const file = new File([text], path.split("/").at(-1) ?? path);
    Object.defineProperty(file, "webkitRelativePath", { value: `${name}/${path}` });
    return file;
  });
}

const REPO = { "fort.yaml": "kind: Bundle\n", "projects/p/project.yaml": "kind: Project\n", "projects/p/agents/a.yaml": "kind: Agent\nname: a\n" };

async function pick(files: File[]) {
  const input = await screen.findByLabelText("Policy folder");
  await act(async () => {
    fireEvent.change(input, { target: { files } });
    await Promise.resolve();
  });
}

async function pickAndSend(files: File[]) {
  await pick(files);
  fireEvent.click(await screen.findByRole("button", { name: "Validate with Fort" }));
  return screen.findByRole("button", { name: /^Apply bundle bbbbbbbbbbbb/ });
}

describe("policy page", () => {
  it("api_007_console_apply_request_id", async () => {
    // contract: API-007 (one request_id per candidate: a double click and a retry reuse it)
    const ids: string[] = [];
    let release: (() => void) | undefined;
    renderPage(
      handlers({
        applyBundle: async (req) => {
          ids.push(req.requestId);
          expect(req.expectedActiveBundleHash).toBe(ACTIVE);
          if (ids.length === 1) {
            await new Promise<void>((r) => (release = r));
            throw new ConnectError("down", Code.Unavailable);
          }
          return { applyId: "apl_1", bundleHash: req.bundle?.archive.length ? `sha256:${"b".repeat(64)}` : "" };
        },
      }),
    );
    const apply = await pickAndSend(folder("repo", REPO));
    fireEvent.click(apply);
    fireEvent.click(apply);
    await waitFor(() => {
      expect(ids).toHaveLength(1);
    });
    await act(async () => {
      release?.();
      await Promise.resolve();
    });
    await screen.findByText(/Fort is unavailable/);
    fireEvent.click(await screen.findByRole("button", { name: /^Apply bundle/ }));
    await screen.findByText(/Applied bundle bbbbbbbbbbbb/);
    expect(ids).toHaveLength(2);
    expect(ids[1]).toBe(ids[0]);
    expect(ids[0]).toMatch(UUID_V4);

    // A new candidate is a new request, and so is the same candidate reviewed again after a
    // success (B, then A, then B again must apply B again, not replay the first answer).
    await pickAndSend(folder("repo", { ...REPO, "projects/p/agents/a.yaml": "kind: Agent\nname: a\n# edited\n" }));
    fireEvent.click(await screen.findByRole("button", { name: /^Apply bundle/ }));
    await waitFor(() => {
      expect(ids).toHaveLength(3);
    });
    await pickAndSend(folder("repo", REPO));
    fireEvent.click(await screen.findByRole("button", { name: /^Apply bundle/ }));
    await waitFor(() => {
      expect(ids).toHaveLength(4);
    });
    expect(new Set(ids.slice(1))).toHaveLength(3);
  });

  it("api_012_console_confirm_removal", async () => {
    // contract: API-012 (the confirm list is the server's, whole: the displayed diff is capped
    // and shows one removed project where the refusal names two; the request carries
    // allowRemovals only after every name is typed)
    const sent: { allow: boolean; id: string }[] = [];
    renderPage(
      handlers({
        diffBundle: () => ({
          activeBundleHash: ACTIVE,
          bundleHash: `sha256:${"b".repeat(64)}`,
          diff: { projects: [{ kind: ChangeKind.REMOVED, project: "alpha", name: "", sections: [], effect: RuntimeEffect.DELETE }] },
        }),
        applyBundle: (req) => {
          sent.push({ allow: req.allowRemovals, id: req.requestId });
          if (!req.allowRemovals) {
            throw fail(Code.FailedPrecondition, {
              reason: "project_removal_not_confirmed",
              message: "this apply removes alpha, beta; confirm it with allow_removals",
              fieldViolations: [
                { field: "projects/alpha", description: "removes 2 agents" },
                { field: "projects/beta", description: "removes 1 agent" },
              ],
            });
          }
          return { applyId: "apl_9", bundleHash: `sha256:${"b".repeat(64)}` };
        },
      }),
    );
    fireEvent.click(await pickAndSend(folder("repo", REPO)));
    // The first request never confirms anything; the refusal opens the confirm step.
    await screen.findByText(/removes 2 agents/);
    expect(sent).toEqual([{ allow: false, id: sent[0]?.id ?? "" }]);
    const confirm = screen.getByRole("button", { name: "Remove and apply" });
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    // One name is not enough: both projects the server named must be typed.
    fireEvent.change(screen.getByLabelText(/Type alpha to confirm/), { target: { value: "alpha" } });
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/Type beta to confirm/), { target: { value: "beta" } });
    expect((confirm as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(confirm);
    await screen.findByText(/Applied bundle bbbbbbbbbbbb/);
    expect(sent.map((r) => r.allow)).toEqual([false, true]);
    // The same review, so the same request id (API-007).
    expect(sent[1]?.id).toBe(sent[0]?.id);
  });

  it("rbac_005_console_shows_missing_permissions", async () => {
    // contract: RBAC-005 (apply is authorised per diff; the console lists what the server says is missing)
    renderPage(
      handlers({
        applyBundle: () => {
          throw fail(Code.PermissionDenied, {
            code: ErrorCode.PERMISSION_DENIED,
            message: "You don't have permission to apply this bundle.",
            missingPermissions: [
              { permission: "projects:create", scope: "global", object: "project support" },
              { permission: "policy:apply", scope: "global", object: "project support" },
            ],
          });
        },
      }),
    );
    fireEvent.click(await pickAndSend(folder("repo", REPO)));
    const alert = await screen.findByText(/This change needs:/);
    const box = alert.closest("[role=alert]");
    expect(box?.textContent).toContain("projects:create at global (project support)");
    expect(box?.textContent).toContain("policy:apply at global (project support)");
  });

  it("api_013_console_step_up_required_text", async () => {
    // contract: API-013 (a widening apply needs a sign-in step-up; the console shows the CLI command)
    renderPage(
      handlers({
        applyBundle: () => {
          throw fail(Code.FailedPrecondition, { code: ErrorCode.STEP_UP_REQUIRED, message: "this apply widens what agents may do and needs a sign-in step-up" });
        },
      }),
    );
    fireEvent.click(await pickAndSend(folder("repo", REPO)));
    const alert = await screen.findByText(/This apply widens what agents may do and needs a sign-in step-up/);
    expect(alert.closest("[role=alert]")?.textContent).toContain("fort apply <dir>");
  });

  it("con_010_policy_text_only", async () => {
    // contract: CON-010 (diagnostics and file lines are text, never markup)
    const evil = "<img src=x onerror=alert(1)>";
    const { container } = renderPage(
      handlers({
        getActiveBundle: () => {
          const archive = writeTar(Object.entries(REPO).sort().map(([path, text]) => ({ path, data: new TextEncoder().encode(text) })));
          return { bundleHash: ACTIVE, source: { format: BundleFormat.TAR, archive: archive ?? new Uint8Array() } };
        },
        validateBundle: () => ({
          ok: true,
          bundleHash: `sha256:${"b".repeat(64)}`,
          diagnostics: [{ severity: DiagnosticSeverity.WARNING, code: "POL-W0412", message: evil, file: "projects/p/agents/a.yaml", line: 3 }],
        }),
      }),
    );
    await pickAndSend(folder("repo", { ...REPO, "projects/p/agents/a.yaml": `kind: Agent\nname: a\n# ${evil}\n` }));
    expect(screen.getAllByText(evil).length).toBeGreaterThan(0);
    expect(await screen.findByText(evil, { selector: ".policy-code__text", exact: false })).toBeDefined();
    expect(container.querySelector("img")).toBeNull();
  });

  it("policy_conflict_reloads", async () => {
    let diffs = 0;
    let actives = 0;
    renderPage(
      handlers({
        getActiveBundle: () => {
          actives += 1;
          return { bundleHash: ACTIVE };
        },
        diffBundle: () => {
          diffs += 1;
          return { activeBundleHash: ACTIVE, bundleHash: `sha256:${"b".repeat(64)}` };
        },
        applyBundle: () => {
          throw fail(Code.Aborted, { code: ErrorCode.BUNDLE_CONFLICT, activeBundleHash: `sha256:${"c".repeat(64)}` });
        },
      }),
    );
    fireEvent.click(await pickAndSend(folder("repo", REPO)));
    await screen.findByText(/Someone applied a different bundle meanwhile/);
    expect(diffs).toBe(2);
    // The active bundle is read again after the conflict: by the summary at load, by each of
    // the two reviews' line-diff base, and by the summary's reload.
    await waitFor(() => {
      expect(actives).toBeGreaterThanOrEqual(4);
    });
  });

  it("policy_not_canonical_message", async () => {
    // design/17 §4. The server reports it as POL-E0306: among validate's diagnostics, or in the
    // BUNDLE_INVALID detail of diff and apply.
    const e0306 = { severity: DiagnosticSeverity.ERROR, code: "POL-E0306", message: "bundle tar is not canonical" };
    renderPage(handlers({ validateBundle: () => ({ ok: false, diagnostics: [e0306] }) }));
    await pick(folder("repo", REPO));
    fireEvent.click(await screen.findByRole("button", { name: "Validate with Fort" }));
    expect(await screen.findByText(/This folder could not be packed like fort packs it/)).toBeDefined();
    expect(screen.getByText("fort apply <dir>")).toBeDefined();
  });

  it("policy_not_canonical_on_apply", async () => {
    const e0306 = { severity: DiagnosticSeverity.ERROR, code: "POL-E0306", message: "bundle tar is not canonical" };
    renderPage(handlers({ applyBundle: () => { throw fail(Code.InvalidArgument, { code: ErrorCode.BUNDLE_INVALID, diagnostics: [e0306] }); } }));
    fireEvent.click(await pickAndSend(folder("repo", REPO)));
    expect(await screen.findByText(/This folder could not be packed like fort packs it/)).toBeDefined();
  });

  it("policy_failed_diff_keeps_its_diagnostics", async () => {
    renderPage(
      handlers({
        diffBundle: () => {
          throw fail(Code.InvalidArgument, {
            code: ErrorCode.BUNDLE_INVALID,
            message: "The bundle has errors.",
            diagnostics: [{ severity: DiagnosticSeverity.ERROR, code: "POL-E0602", message: "provider overlaps a backend", file: "projects/p/agents/a.yaml", line: 4 }],
          });
        },
      }),
    );
    await pick(folder("repo", REPO));
    fireEvent.click(await screen.findByRole("button", { name: "Validate with Fort" }));
    expect(await screen.findByText("provider overlaps a backend")).toBeDefined();
    expect(screen.getByText("projects/p/agents/a.yaml:4")).toBeDefined();
  });

  it("policy_failed_apply_shows_its_diagnostics", async () => {
    // Apply compiles again: a provider removed since the diff makes it BUNDLE_INVALID.
    renderPage(
      handlers({
        applyBundle: () => {
          throw fail(Code.InvalidArgument, {
            code: ErrorCode.BUNDLE_INVALID,
            message: "The bundle has errors.",
            diagnostics: [{ severity: DiagnosticSeverity.ERROR, code: "POL-E0404", message: "provider anthropic is not registered in project p", file: "projects/p/agents/a.yaml", line: 2 }],
          });
        },
      }),
    );
    fireEvent.click(await pickAndSend(folder("repo", REPO)));
    expect(await screen.findByText("provider anthropic is not registered in project p")).toBeDefined();
    expect(screen.getByText("projects/p/agents/a.yaml:2")).toBeDefined();
  });

  it("policy_line_diff_matches_the_diffed_bundle", async () => {
    // Another apply lands between the page's load and the diff: the line diff must compare
    // against the bundle the diff (and so the apply) is made against.
    const tarOf = (files: Record<string, string>) =>
      writeTar(Object.entries(files).sort().map(([path, text]) => ({ path, data: new TextEncoder().encode(text) }))) ?? new Uint8Array();
    const OTHER = `sha256:${"c".repeat(64)}`;
    let active = { hash: ACTIVE, files: REPO };
    renderPage(
      handlers({
        getActiveBundle: () => ({ bundleHash: active.hash, source: { format: BundleFormat.TAR, archive: tarOf(active.files) } }),
        diffBundle: () => {
          active = { hash: OTHER, files: { ...REPO, "projects/p/agents/a.yaml": "kind: Agent\nname: a\n# applied by someone else\n" } };
          return { activeBundleHash: OTHER, bundleHash: `sha256:${"b".repeat(64)}` };
        },
      }),
    );
    await screen.findByText("aaaaaaaaaaaa");
    await pickAndSend(folder("repo", { ...REPO, "projects/p/agents/a.yaml": "kind: Agent\nname: a\n# mine\n" }));
    expect(await screen.findByText("# applied by someone else", { selector: ".policy-code__text", exact: false })).toBeDefined();
  });

  it("policy_invalid_blocks_apply", async () => {
    let diffs = 0;
    renderPage(
      handlers({
        validateBundle: () => ({
          ok: false,
          diagnostics: [{ severity: DiagnosticSeverity.ERROR, code: "POL-E0601", message: "egress overlaps a backend", file: "projects/p/agents/a.yaml", line: 2, column: 3 }],
        }),
        diffBundle: () => {
          diffs += 1;
          return {};
        },
      }),
    );
    await pick(folder("repo", REPO));
    fireEvent.click(await screen.findByRole("button", { name: "Validate with Fort" }));
    expect(await screen.findByText("egress overlaps a backend")).toBeDefined();
    expect(screen.getByText("projects/p/agents/a.yaml:2:3")).toBeDefined();
    expect(screen.queryByRole("button", { name: /^Apply bundle/ })).toBeNull();
    expect(diffs).toBe(0);
  });

  it("policy_apply_hidden_without_permission", async () => {
    renderPage(handlers(), [{ permission: "policy:read", scope: "global" }]);
    await pick(folder("repo", REPO));
    fireEvent.click(await screen.findByRole("button", { name: "Validate with Fort" }));
    await screen.findByText("What changes");
    expect(screen.queryByRole("button", { name: /^Apply bundle/ })).toBeNull();
  });

  it("policy_folder_lists_files_before_send", async () => {
    // Owner decision 1(a) on PR #176: every file is listed before anything is sent.
    let sent = 0;
    renderPage(handlers({ validateBundle: () => { sent += 1; return { ok: true }; } }));
    await pick(folder("repo", { ...REPO, "README.md": "ignored\n", ".git/HEAD": "ref\n" }));
    const list = await screen.findByRole("list", { name: "Files to send" });
    expect(Array.from(list.querySelectorAll("li"), (li) => li.firstChild?.textContent)).toEqual(["fort.yaml", "projects/p/agents/a.yaml", "projects/p/project.yaml"]);
    expect(sent).toBe(0);
    fireEvent.click(screen.getByRole("button", { name: "Validate with Fort" }));
    await waitFor(() => {
      expect(sent).toBe(1);
    });
  });

  it("policy_folder_limit_notice", async () => {
    renderPage(handlers());
    const limit = "A browser can't see shortcuts or empty folders. fort policy validate runs every check.";
    expect((await screen.findByText(/A browser can't see shortcuts/)).textContent).toBe(limit);
    await pick(folder("repo", REPO));
    expect((await screen.findByText(/A browser can't see shortcuts/)).textContent).toBe(limit);
  });

  it("policy_unreadable_tar_recovers", async () => {
    renderPage(handlers());
    const bad = new File(["x"], "bundle.tar");
    Object.defineProperty(bad, "arrayBuffer", { value: () => Promise.reject(new DOMException("gone", "NotReadableError")) });
    const input = await screen.findByLabelText("Bundle .tar");
    await act(async () => {
      fireEvent.change(input, { target: { files: [bad] } });
      await Promise.resolve();
    });
    expect(await screen.findByText(/The browser could not read bundle.tar/)).toBeDefined();
    await pick(folder("repo", REPO));
    expect(await screen.findByRole("list", { name: "Files to send" })).toBeDefined();
  });

  it("policy_local_errors_send_nothing", async () => {
    let sent = 0;
    renderPage(handlers({ validateBundle: () => { sent += 1; return { ok: true }; } }));
    await pick(folder("repo", { ...REPO, "projects/p/agents/a.yml": "x\n" }));
    expect(await screen.findByText(/can't be packed as a policy bundle/)).toBeDefined();
    expect(screen.getByText("POL-E0301")).toBeDefined();
    expect(sent).toBe(0);
    // The pickers stay, so a corrected folder can be picked.
    await pick(folder("repo", REPO));
    expect(await screen.findByRole("list", { name: "Files to send" })).toBeDefined();
  });
});
