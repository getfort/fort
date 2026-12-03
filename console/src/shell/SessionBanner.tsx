import { Button, Icon } from "../design/index.js";
import { useBanner } from "./banner.js";

/** The session-expiry warning, and "Your session changed; reload" after a CSRF refusal. */
export function SessionBanner({ reloadDocument = () => { location.reload(); } }: { readonly reloadDocument?: () => void }) {
  const banner = useBanner();
  if (banner.kind === "none") return null;
  if (banner.kind === "changed") {
    return (
      <div className="fort-session-banner fort-session-banner--error" role="alert">
        <Icon name="lock" />
        <span>Your session changed; reload.</span>
        <Button size="sm" onClick={() => { reloadDocument(); }}>
          Reload
        </Button>
      </div>
    );
  }
  const minutes = Math.max(0, Math.ceil(banner.msLeft / 60_000));
  return (
    <div className="fort-session-banner" role="status">
      <Icon name="clock" />
      <span>
        {minutes > 0
          ? `Your session ends in ${String(minutes)} min. Save your work and sign in again.`
          : "Your session has ended. Sign in again."}
      </span>
    </div>
  );
}
