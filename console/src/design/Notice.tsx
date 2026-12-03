import type { ReactNode } from "react";

/** Props of [`Notice`]. */
export interface NoticeProps {
  readonly tone: "info" | "warn" | "error";
  readonly icon?: ReactNode;
  readonly children: ReactNode;
}

/** A strip of text: the amber "data, not instructions" line, errors, info. */
export function Notice({ tone, icon, children }: NoticeProps) {
  return (
    <div className={`fort-notice fort-notice--${tone}`} role={tone === "error" ? "alert" : "note"}>
      {icon !== undefined && <span className="fort-notice__icon" aria-hidden="true">{icon}</span>}
      <span>{children}</span>
    </div>
  );
}
