import { useState } from "react";

import { useSessionLifetime, useClient } from "../../api/clients.js";
import { Button, Dialog, Icon, Notice, TextField } from "../../design/index.js";
import { IdentityService, type Principal } from "../../gen/fort/v1/identity_service_pb.js";
import { Segmented } from "./controls.js";
import { principalName } from "./format.js";
import { TokenOnce } from "./TokenOnce.js";
import { useAction, useRefreshBump } from "./useAction.js";

const HOUR = 3_600;
const DAY = 24 * HOUR;
/** design/05 §2.4: default 90 d, min 1 h, max 365 d. */
const TTL_MIN_S = HOUR;
const TTL_MAX_S = 365 * DAY;
const DESCRIPTION_MAX = 256;

type Preset = "1d" | "30d" | "90d" | "365d" | "custom";
const PRESETS: readonly (readonly [Preset, string])[] = [
  ["1d", "1 day"],
  ["30d", "30 days"],
  ["90d", "90 days"],
  ["365d", "365 days"],
  ["custom", "Custom"],
];
const SECONDS: Record<Exclude<Preset, "custom">, number> = { "1d": DAY, "30d": 30 * DAY, "90d": 90 * DAY, "365d": 365 * DAY };

/** The TTL in seconds for a preset or a custom number of hours, or why it is refused.
 * @public (unit-tested) */
export function ttlSeconds(preset: Preset, hours: string): { readonly seconds: number } | { readonly problem: string } {
  if (preset !== "custom") return { seconds: SECONDS[preset] };
  const h = Number(hours.trim());
  if (hours.trim() === "" || !Number.isInteger(h)) return { problem: "Whole hours, from 1 to 8760." };
  const seconds = h * HOUR;
  if (seconds < TTL_MIN_S) return { problem: "At least 1 hour." };
  if (seconds > TTL_MAX_S) return { problem: "At most 365 days (8760 hours)." };
  return { seconds };
}

/** "Issue token…" for one service account, then the one-time dialog. The secret is held only
 *  while that dialog is open, and only handed to `TokenOnce`; closing drops it. */
export function IssueToken({ account, onClose }: { readonly account: Principal; readonly onClose: () => void }) {
  const lifetime = useSessionLifetime();
  const identity = useClient(IdentityService);
  const [description, setDescription] = useState("");
  const [preset, setPreset] = useState<Preset>("90d");
  const [hours, setHours] = useState("");
  const [issued, setIssued] = useState<{ readonly token: string; readonly prefix: string }>();
  const ttl = ttlSeconds(preset, hours);
  const refresh = useRefreshBump();
  // The page's re-reads (WhoAmI and the tables) wait until the one-time dialog closes: a failed or
  // changed WhoAmI could otherwise unmount it and lose the secret before it is saved.
  const issue = useAction(
    (seconds: number) =>
      identity.issueToken({ serviceAccountId: account.id, description: description.trim(), ttl: { seconds: BigInt(seconds) } }),
    { defer: true },
  );
  // While IssueToken is in flight the dialog stays open: closing it would lose the only copy of
  // the secret the answer carries.
  const dismiss = () => {
    if (!issue.busy) lifetime.runIfCurrent(onClose);
  };
  const ready = "seconds" in ttl && description.length <= DESCRIPTION_MAX;

  const submit = async () => {
    if (!lifetime.isCurrent() || !("seconds" in ttl)) return;
    const res = await issue.run(ttl.seconds);
    if (lifetime.isCurrent() && res !== undefined) setIssued({ token: res.token, prefix: res.info?.prefix ?? "" });
  };

  if (issued !== undefined) {
    return (
      <TokenOnce
        token={issued.token}
        prefix={issued.prefix}
        account={principalName(account)}
        onClose={() => {
          if (!lifetime.isCurrent()) return;
          setIssued(undefined);
          refresh();
          lifetime.runIfCurrent(onClose);
        }}
      />
    );
  }
  return (
    <Dialog
      open
      icon={<Icon name="lock" size={22} />}
      eyebrow={`Service account · ${principalName(account)}`}
      title="Issue a token"
      onClose={dismiss}
      footer={
        <>
          <Button variant="ghost" disabled={issue.busy} onClick={dismiss}>Cancel</Button>
          <Button variant="primary" disabled={!ready || issue.busy} onClick={() => { void submit(); }}>
            {issue.busy ? "Issuing…" : "Issue token"}
          </Button>
        </>
      }
    >
      <TextField label="Description" hint="what uses it, e.g. CI deploys" value={description} onChange={setDescription} maxLength={DESCRIPTION_MAX} autoFocus />
      <Segmented<Preset> label="Expires after" value={preset} options={PRESETS} onChange={setPreset} />
      {preset === "custom" && (
        <TextField
          label="Hours"
          hint="1 to 8760"
          value={hours}
          onChange={setHours}
          mono
          {...("problem" in ttl && hours !== "" ? { error: ttl.problem } : {})}
        />
      )}
      <p className="access-hint">Every token expires; at most 10 can be active per account. The token is shown once, right after this.</p>
      {issue.error !== undefined && <Notice tone="error">{issue.error}</Notice>}
    </Dialog>
  );
}
