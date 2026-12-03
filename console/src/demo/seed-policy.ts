// The demo's policy data (card M22f; coordinator's decision on PR #176): the active bundle's
// source, the policy repo in `policy/active/`, packed by the console's own canonical packer.
// `policy/change/` is the same repo with a sample change, for the folder picker in the video.
import { create } from "@bufbuild/protobuf";
import { timestampFromMs } from "@bufbuild/protobuf/wkt";

import { PrincipalKind } from "../gen/fort/v1/common_pb.js";
import { type GetActiveBundleResponse, GetActiveBundleResponseSchema } from "../gen/fort/v1/policy_service_pb.js";
import { type BundleFile, canonicalBundle } from "../policy/canonical.js";

const ACTIVE = import.meta.glob<string>("./policy/active/**/*.yaml", { query: "?raw", import: "default", eager: true });
// The payments story's repo (FU #186), served instead with `?demo=payments`.
const PAYMENTS = import.meta.glob<string>("./payments/policy/active/**/*.yaml", { query: "?raw", import: "default", eager: true });

/** Each story's active repo, the prefix its glob keys carry, and who applied it. */
const STORIES = {
  sre: { files: ACTIVE, prefix: "./policy/active/", appliedBy: { id: "usr_dev", display: "Dev Patel" } },
  payments: { files: PAYMENTS, prefix: "./payments/policy/active/", appliedBy: { id: "usr_yuki", display: "Yuki Nakamura" } },
} as const;

/** The active bundle's files, as the folder picker would list them. */
function activeSource(story: keyof typeof STORIES) {
  const utf8 = new TextEncoder();
  const { files, prefix } = STORIES[story];
  return Object.entries(files).map(([key, text]) => {
    const bytes = utf8.encode(text);
    return { path: key.replace(prefix, ""), size: bytes.length, read: () => Promise.resolve(bytes) };
  });
}

/** One stored bundle of the demo. */
export interface DemoBundle {
  readonly hash: string;
  readonly tar: Uint8Array<ArrayBuffer>;
  readonly files: readonly BundleFile[];
  readonly info: GetActiveBundleResponse;
}

/** Projects, agents and tool servers in a bundle's files. */
export function counts(files: readonly BundleFile[]) {
  const n = (dir: string) => files.filter((f) => f.path.split("/")[2] === dir).length;
  return {
    projectCount: files.filter((f) => /^projects\/[^/]+\/project\.yaml$/.test(f.path)).length,
    agentCount: n("agents"),
    toolServerCount: n("tool-servers"),
  };
}

/**
 * The active bundle at `now`. Its hash is the seed's (`seed.bundle`, shown on the Overview and
 * on every agent), so the demo's screens agree; its source is `policy/active/`.
 */
export async function demoActiveBundle(seedHash: string, now: number, story: keyof typeof STORIES = "sre"): Promise<DemoBundle> {
  const packed = await canonicalBundle({ kind: "dir", files: activeSource(story) });
  if (!packed.ok) throw new Error("the demo's active policy does not pack");
  const hash = `sha256:${seedHash.replace(/^sha256:/, "")}`;
  return {
    hash,
    tar: packed.bundle.tar,
    files: packed.bundle.files,
    info: create(GetActiveBundleResponseSchema, {
      bundleHash: hash,
      schemaVersion: 1,
      engineId: "cedar@4.14.0",
      appliedBy: { ...STORIES[story].appliedBy, kind: PrincipalKind.USER },
      appliedTime: timestampFromMs(now - 2 * 3_600_000),
      applyId: "apl_01JCK00001",
      ...counts(packed.bundle.files),
    }),
  };
}
