/** Tones for [`Pill`] and [`DecisionDot`]. */
export type Tone = "allow" | "ask" | "deny" | "neutral" | "brand";

/** Props of [`Pill`]. `children` may be API text: it is rendered as text only (CON-010). */
export interface PillProps {
  readonly tone: Tone;
  readonly dot?: "filled" | "ring" | "square" | "none";
  readonly mono?: boolean;
  readonly children: string;
}

/** A status pill: RUNNING, STOPPED, the runtime pill… */
export function Pill({ tone, dot = "filled", mono = false, children }: PillProps) {
  return (
    <span className={`fort-pill fort-pill--${tone}${mono ? " fort-pill--mono" : ""}`}>
      {dot !== "none" && <span className={`fort-pill__dot fort-pill__dot--${dot}`} aria-hidden="true" />}
      {children}
    </span>
  );
}
