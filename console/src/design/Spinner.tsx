import "./approvals-kit.css";

/** A turning ring; `label` is what screen readers hear (console text). */
export function Spinner({ label }: { readonly label: string }) {
  return (
    <span className="fort-spinner" role="status">
      <span className="visually-hidden">{label}</span>
    </span>
  );
}
