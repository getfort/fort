/** A small amber count, as on the sidebar's Approvals item. Hidden when zero. */
export function Badge({ count, label }: { readonly count: number; readonly label: string }) {
  if (count <= 0) return null;
  return (
    <span className="fort-badge">
      {count > 99 ? "99+" : String(count)}
      <span className="visually-hidden"> {label}</span>
    </span>
  );
}
