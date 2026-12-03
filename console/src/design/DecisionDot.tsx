/** Props of [`DecisionDot`]. */
export interface DecisionDotProps {
  readonly decision: "allow" | "ask" | "deny";
  /** Shown next to the dot; defaults to the decision in capitals. Rendered as text only. */
  readonly label?: string;
}

/** A Warden decision: a coloured dot and its word. */
export function DecisionDot({ decision, label }: DecisionDotProps) {
  return (
    <span className={`fort-decision fort-decision--${decision}`}>
      <span className="fort-decision__dot" aria-hidden="true" />
      {label ?? decision.toUpperCase()}
    </span>
  );
}
