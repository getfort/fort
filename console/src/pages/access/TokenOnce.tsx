import { useSessionLifetime } from "../../api/clients.js";
import { useState } from "react";

import { Button, Dialog, Icon, MonoId, Notice } from "../../design/index.js";

/** Props of [`TokenOnce`]. `token` is the secret from `IssueTokenResponse.token`. */
export interface TokenOnceProps {
  readonly token: string;
  readonly prefix: string;
  readonly account: string;
  /** Called on "I've saved it" (or the dialog's close): the parent drops the secret. */
  readonly onClose: () => void;
}

/**
 * The one-time token dialog (AUTH-002, API-002; design/17 §2.4). The secret is shown here and
 * nowhere else: as a text node in this dialog, and on the clipboard when Copy is pressed. It is
 * never stored, logged, put in the URL, a `title` or an aria attribute, and no other component
 * receives it. There is no "show again": once closed, only the prefix remains.
 */
export function TokenOnce({ token, prefix, account, onClose }: TokenOnceProps) {
  const lifetime = useSessionLifetime();
  const [copy, setCopy] = useState<"idle" | "copied" | "failed">("idle");
  const copyToken = async () => {
    if (!lifetime.isCurrent()) return;
    try {
      await navigator.clipboard.writeText(token);
      if (lifetime.isCurrent()) setCopy("copied");
    } catch {
      if (lifetime.isCurrent()) setCopy("failed");
    }
  };
  return (
    <Dialog
      open
      icon={<Icon name="lock" size={22} />}
      eyebrow={`New token · ${account}`}
      title="Copy this token now"
      onClose={() => { lifetime.runIfCurrent(onClose); }}
      footer={<Button variant="primary" onClick={() => { lifetime.runIfCurrent(onClose); }}>I&apos;ve saved it</Button>}
    >
      <Notice tone="warn" icon={<Icon name="shield" />}>
        It won&apos;t be shown again. Fort keeps only a hash; if it is lost, revoke it and issue a new one.
      </Notice>
      <div className="access-token">
        <code className="access-token__value">{token}</code>
        <Button icon={<Icon name="file" />} onClick={() => { void copyToken(); }}>
          {copy === "copied" ? "Copied" : "Copy"}
        </Button>
      </div>
      {copy === "failed" && <p className="access-hint">The browser refused the clipboard. Select the token and copy it by hand.</p>}
      <p className="access-hint">
        From now on the token list shows only its prefix, <MonoId value={prefix} tone="chip" />.
      </p>
    </Dialog>
  );
}
