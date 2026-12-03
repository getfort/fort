/** Props of [`MonoId`]. `value` is API text: rendered as text only (CON-010). */
export interface MonoIdProps {
  readonly value: string;
  /** Show only the first `prefix` characters (the full value stays available to screen readers). */
  readonly prefix?: number;
  readonly tone?: "plain" | "chip" | "deny";
}

/** An id or hash in the monospace face. No `title` attribute (design/17 §3.8). */
export function MonoId({ value, prefix, tone = "plain" }: MonoIdProps) {
  const shown = prefix !== undefined && value.length > prefix ? value.slice(0, prefix) : value;
  return (
    <span className={`fort-mono fort-mono--${tone}`}>
      {shown === value ? (
        value
      ) : (
        <>
          <span aria-hidden="true">{shown}</span>
          <span className="visually-hidden">{value}</span>
        </>
      )}
    </span>
  );
}
