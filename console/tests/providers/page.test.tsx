// The Providers page: params as JSON text, the recovery advice when degraded, and delete that
// needs the typed name, shows fortd's refusal, and is hidden without providers:manage.
import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { ErrorDetailSchema } from "../../src/gen/fort/v1/common_pb.js";
import ProvidersPage from "../../src/pages/providers/index.js";
import { expectLiteral } from "../support/payloads.js";
import { fakeFortd, provider, renderAt, whoAmI } from "../projects/support.js";

describe("providers page", () => {
  it("shows params as pretty JSON text and the recovery advice", async () => {
    const vertex = provider("vertex", { status: "degraded", recovery: "reauthorize", params: { project_id: "acme", regions: ["eu"], note: "<b>x</b>", nested: { a: 1 } } });
    const { transport } = fakeFortd({ providers: [vertex] });
    renderAt("/providers", "/providers?provider=prj_ops/vertex", ProvidersPage, transport);
    const detail = await screen.findByRole("region", { name: /Provider .*vertex/ });
    expect(within(detail).getByText(/The credential was refused/)).toBeTruthy();
    const json = detail.querySelector(".fort-ptp-json");
    expect(json?.textContent).toBe(JSON.stringify({ project_id: "acme", regions: ["eu"], note: "<b>x</b>", nested: { a: 1 } }, null, 2));
    expectLiteral(detail, "<b>x</b>");
  });

  it("delete needs the typed name and shows fortd's refusal", async () => {
    const { transport } = fakeFortd({
      providerImpl: {
        deleteProvider: () => {
          const message = "provider anthropic is referenced by ops/sre-agent";
          throw new ConnectError(message, Code.FailedPrecondition, undefined, [{ desc: ErrorDetailSchema, value: create(ErrorDetailSchema, { message }) }]);
        },
      },
    });
    renderAt("/providers", "/providers?provider=prj_ops/anthropic", ProvidersPage, transport);
    const detail = await screen.findByRole("region", { name: /Provider .*anthropic/ });
    fireEvent.click(within(detail).getByRole("button", { name: "Delete…" }));
    const dialog = await screen.findByRole("dialog");
    const confirm = within(dialog).getByRole("button", { name: "Delete provider" });
    expect(confirm.hasAttribute("disabled")).toBe(true);
    fireEvent.change(within(dialog).getByRole("textbox"), { target: { value: "anthropic" } });
    expect(confirm.hasAttribute("disabled")).toBe(false);
    fireEvent.click(confirm);
    expect(await within(dialog).findByText(/referenced by ops\/sre-agent/)).toBeTruthy();
  });

  it("hides delete without providers:manage and shows the CLI command instead", async () => {
    const { transport } = fakeFortd({ me: whoAmI("project:prj_other") });
    renderAt("/providers", "/providers?provider=prj_ops/anthropic", ProvidersPage, transport);
    const detail = await screen.findByRole("region", { name: /Provider .*anthropic/ });
    expect(within(detail).queryByRole("button", { name: "Delete…" })).toBeNull();
    expect(within(detail).getByText("fort provider delete anthropic --project ops")).toBeTruthy();
  });
});
