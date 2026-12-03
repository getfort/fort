import type { ReactNode } from "react";

/** Props of [`StatTile`]. `label` and `value` are rendered as text only (CON-010). */
export interface StatTileProps {
  readonly label: string;
  readonly value: string;
  readonly detail?: ReactNode;
  readonly aside?: ReactNode;
}

/** A number tile: small caps label, large serif value, a detail line. */
export function StatTile({ label, value, detail, aside }: StatTileProps) {
  return (
    <div className="fort-stat">
      <div className="fort-stat__main">
        <div className="fort-stat__label">{label}</div>
        <div className="fort-stat__value">{value}</div>
        {detail !== undefined && <div className="fort-stat__detail">{detail}</div>}
      </div>
      {aside !== undefined && <div className="fort-stat__aside">{aside}</div>}
    </div>
  );
}
