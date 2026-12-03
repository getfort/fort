// How the Access tables word times, scopes and binding subjects. Every string returned here is
// rendered as a text node (CON-010).
import type { Timestamp } from "@bufbuild/protobuf/wkt";
import { timestampMs } from "@bufbuild/protobuf/wkt";

import { PrincipalKind } from "../../gen/fort/v1/common_pb.js";
import type { Principal, Subject } from "../../gen/fort/v1/identity_service_pb.js";
import type { Project } from "../../gen/fort/v1/project_service_pb.js";

const DATE = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

/** `31 Oct 2026`, or a dash. */
export function dateOnly(ts: Timestamp | undefined): string {
  return ts === undefined ? "—" : DATE.format(timestampMs(ts));
}

/** `4 min ago`, `3 h ago`, `12 d ago`, or `never`. */
export function ago(ts: Timestamp | undefined, now: number): string {
  if (ts === undefined) return "never";
  const s = Math.max(0, Math.round((now - timestampMs(ts)) / 1_000));
  if (s < 60) return "just now";
  if (s < 3_600) return `${String(Math.floor(s / 60))} min ago`;
  if (s < 86_400) return `${String(Math.floor(s / 3_600))} h ago`;
  return `${String(Math.floor(s / 86_400))} d ago`;
}

/** A principal's name for people: display, else service-account name, else id. */
export function principalName(p: Principal): string {
  return p.display !== "" ? p.display : p.name !== "" ? p.name : p.localUsername !== "" ? p.localUsername : p.id;
}

/** The kind of a principal in words. */
export function kindLabel(kind: PrincipalKind): string {
  if (kind === PrincipalKind.USER) return "User";
  if (kind === PrincipalKind.SERVICE_ACCOUNT) return "Service account";
  if (kind === PrincipalKind.LOCAL_ADMIN) return "Local admin";
  if (kind === PrincipalKind.LOCAL_USER) return "Local user";
  if (kind === PrincipalKind.SYSTEM) return "System";
  return "Unknown";
}

/** A wire scope (`global` or `project:<id>`) for people, with the project id when there is one. */
export function scopeLabel(scope: string, projects: readonly Project[]): { readonly label: string; readonly id?: string } {
  if (scope === "global") return { label: "Everywhere" };
  const id = scope.startsWith("project:") ? scope.slice("project:".length) : scope;
  const project = projects.find((p) => p.id === id);
  return { label: project !== undefined ? project.name : "Unknown project", id };
}

/** A binding subject: its kind, main text and a detail line. */
export function subjectText(
  subject: Subject | undefined,
  principals: readonly Principal[],
): { readonly kind: string; readonly text: string; readonly detail: string } {
  const k = subject?.kind;
  if (k === undefined || k.case === undefined) return { kind: "Unknown", text: "—", detail: "" };
  if (k.case === "oidc") return { kind: "OIDC subject", text: k.value.subject, detail: k.value.issuerName };
  if (k.case === "group") return { kind: "Group", text: k.value.name, detail: k.value.issuerName };
  const p = principals.find((x) => x.id === k.value);
  const kind = k.case === "userId" ? "User" : "Service account";
  return { kind, text: p !== undefined ? principalName(p) : k.value, detail: p !== undefined ? (p.oidcSubject !== "" ? p.oidcSubject : p.id) : "" };
}
