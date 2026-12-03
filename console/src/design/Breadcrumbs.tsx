import { Link } from "react-router";

/** One step of [`Breadcrumbs`]; `label` is rendered as text only (CON-010). */
export interface Crumb {
  readonly label: string;
  readonly to?: string;
}

/** `prod-eu-1 / Agents / platform-ops / sre-agent`. The last crumb is the current page. */
export function Breadcrumbs({ items }: { readonly items: readonly Crumb[] }) {
  return (
    <nav aria-label="Breadcrumb" className="fort-crumbs">
      <ol>
        {items.map((item, i) => {
          const last = i === items.length - 1;
          return (
            <li key={`${String(i)}-${item.label}`} aria-current={last ? "page" : undefined}>
              {item.to !== undefined && !last ? <Link to={item.to}>{item.label}</Link> : item.label}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
