// The demo's model providers (card M22h; coordinator decision 1a on PR #181). They match the
// providers the seed's agents name. Metadata only: variable names, never values (owner decision D4).
import { create } from "@bufbuild/protobuf";
import type { JsonObject } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";

import { CredentialMode, type Provider, ProviderKind, ProviderSchema } from "../gen/fort/v1/provider_service_pb.js";

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

interface Row {
  readonly project: string;
  readonly name: string;
  readonly kind: ProviderKind;
  readonly mode: CredentialMode;
  readonly params: JsonObject;
  readonly credentialEnv: readonly string[];
  readonly configEnv?: readonly string[];
  readonly status?: string;
  readonly recovery?: string;
  readonly expiresIn?: number;
  readonly usedBy: readonly string[];
  readonly created: [string, number];
  readonly rotated?: [string, number];
}

const ROWS: readonly Row[] = [
  { project: "platform-ops", name: "anthropic", kind: ProviderKind.ANTHROPIC, mode: CredentialMode.API_KEY, params: { kind: "anthropic" }, credentialEnv: ["ANTHROPIC_API_KEY"], usedBy: ["platform-ops/sre-agent"], created: ["Sara Haddad", 40 * DAY], rotated: ["Sara Haddad", 12 * DAY] },
  { project: "platform-ops", name: "openai", kind: ProviderKind.OPENAI, mode: CredentialMode.API_KEY, params: { kind: "openai" }, credentialEnv: ["OPENAI_API_KEY"], usedBy: ["platform-ops/k8s-janitor"], created: ["Dana Ito", 21 * DAY] },
  {
    project: "platform-ops",
    name: "local-llm",
    kind: ProviderKind.OPENAI_COMPATIBLE,
    mode: CredentialMode.API_KEY,
    params: { kind: "openai-compatible", base_url: "https://llm.internal.acme.example/v1", auth: { type: "bearer" }, key_env: "OPENAI_API_KEY", base_url_env: "OPENAI_BASE_URL", allowed_ips: ["10.40.0.0/16"] },
    credentialEnv: ["OPENAI_API_KEY"],
    configEnv: ["OPENAI_BASE_URL"],
    usedBy: [],
    created: ["Dana Ito", 3 * DAY],
  },
  {
    project: "billing",
    name: "bedrock",
    kind: ProviderKind.BEDROCK,
    mode: CredentialMode.AWS_ASSUME_ROLE,
    params: { kind: "bedrock", regions: ["eu-west-1"], fips: false, role_arn: "arn:aws:iam::123456789012:role/fort-bedrock-billing", session_name: "fort-bedrock" },
    credentialEnv: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"],
    configEnv: ["AWS_REGION"],
    expiresIn: 42 * MIN,
    usedBy: ["billing/invoice-recon"],
    created: ["Omar Khalil", 18 * DAY],
  },
  { project: "billing", name: "anthropic", kind: ProviderKind.ANTHROPIC, mode: CredentialMode.API_KEY, params: { kind: "anthropic" }, credentialEnv: ["ANTHROPIC_API_KEY"], usedBy: ["billing/refund-assistant"], created: ["Omar Khalil", 18 * DAY] },
  { project: "data", name: "anthropic", kind: ProviderKind.ANTHROPIC, mode: CredentialMode.API_KEY, params: { kind: "anthropic" }, credentialEnv: ["ANTHROPIC_API_KEY"], usedBy: ["data/etl-watcher"], created: ["Lina Park", 25 * DAY] },
  {
    project: "data",
    name: "vertex",
    kind: ProviderKind.VERTEX,
    mode: CredentialMode.GCP_SERVICE_ACCOUNT,
    params: { kind: "vertex", project_id: "acme-analytics", regions: ["europe-west4"], client_email: "fort-vertex@acme-analytics.iam.gserviceaccount.com" },
    credentialEnv: ["GOOGLE_APPLICATION_CREDENTIALS"],
    configEnv: ["GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_LOCATION"],
    status: "degraded",
    recovery: "reauthorize",
    expiresIn: -20 * MIN,
    usedBy: ["data/report-writer"],
    created: ["Lina Park", 25 * DAY],
    rotated: ["Lina Park", 90 * DAY],
  },
  { project: "support", name: "anthropic", kind: ProviderKind.ANTHROPIC, mode: CredentialMode.API_KEY, params: { kind: "anthropic" }, credentialEnv: ["ANTHROPIC_API_KEY"], usedBy: ["support/ticket-triage"], created: ["Lina Park", 60 * DAY] },
];

/** The demo's providers. */
export function demoProviders(now: number): Provider[] {
  return ROWS.map((r) =>
    create(ProviderSchema, {
      id: `prv_${r.project}_${r.name}`,
      project: `prj_${r.project}`,
      name: r.name,
      kind: r.kind,
      mode: r.mode,
      params: r.params,
      profileId: `${r.params["kind"] as string}-v1`,
      profileSha256: Array.from(`${r.project}${r.name}`.padEnd(32, "0"), (c) => (c.charCodeAt(0) % 16).toString(16)).join("").repeat(2),
      templateVersion: 1,
      credentialEnv: [...r.credentialEnv],
      configEnv: [...(r.configEnv ?? [])],
      status: r.status ?? "ready",
      recovery: r.recovery ?? "",
      ...(r.expiresIn !== undefined ? { credentialExpiresAt: timestampFromMs(now + r.expiresIn) } : {}),
      referencedBy: [...r.usedBy],
      createdAt: timestampFromMs(now - r.created[1]),
      createdBy: r.created[0],
      ...(r.rotated !== undefined ? { rotatedAt: timestampFromMs(now - r.rotated[1]), rotatedBy: r.rotated[0] } : {}),
    }),
  );
}
