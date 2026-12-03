import type { ReactNode } from "react";

/** Props of [`Card`]. `title` and `subtitle` are rendered as text only (CON-010). */
export interface CardProps {
  readonly title?: string;
  readonly subtitle?: string;
  readonly action?: ReactNode;
  readonly flush?: boolean;
  readonly children: ReactNode;
}

/** A white panel with an optional serif title row. */
export function Card({ title, subtitle, action, flush = false, children }: CardProps) {
  return (
    <section className="fort-card">
      {(title !== undefined || action !== undefined) && (
        <header className="fort-card__head">
          {title !== undefined && <h2 className="fort-card__title">{title}</h2>}
          {subtitle !== undefined && <span className="fort-card__subtitle">{subtitle}</span>}
          {action !== undefined && <div className="fort-card__action">{action}</div>}
        </header>
      )}
      <div className={flush ? "fort-card__body fort-card__body--flush" : "fort-card__body"}>{children}</div>
    </section>
  );
}
