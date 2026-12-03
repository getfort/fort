import type { Key, ReactNode } from "react";

/** One column of a [`Table`]. */
export interface Column<T> {
  readonly key: string;
  readonly header: string;
  readonly render: (row: T) => ReactNode;
  readonly width?: "narrow" | "wide";
}

/** Props of [`Table`]. Cells render through `render`; strings there are text only (CON-010). */
export interface TableProps<T> {
  readonly columns: readonly Column<T>[];
  readonly rows: readonly T[];
  readonly rowKey: (row: T) => Key;
  readonly onRowClick?: (row: T) => void;
  readonly empty: string;
  readonly caption?: string;
}

/** A data table with small-caps headers and optional clickable rows. */
export function Table<T>({ columns, rows, rowKey, onRowClick, empty, caption }: TableProps<T>) {
  return (
    <table className="fort-table">
      {caption !== undefined && <caption className="visually-hidden">{caption}</caption>}
      <thead>
        <tr>
          {columns.map((c) => (
            <th key={c.key} scope="col" className={c.width ? `fort-table__${c.width}` : undefined}>
              {c.header}
            </th>
          ))}
          {onRowClick && <th aria-hidden="true" className="fort-table__chevron" />}
        </tr>
      </thead>
      <tbody>
        {rows.length === 0 && (
          <tr>
            <td colSpan={columns.length + (onRowClick ? 1 : 0)} className="fort-table__empty">
              {empty}
            </td>
          </tr>
        )}
        {rows.map((row) => (
          <tr
            key={rowKey(row)}
            className={onRowClick ? "fort-table__row--link" : undefined}
            // A clickable row is a keyboard target too: Tab reaches it, Enter or Space opens it.
            tabIndex={onRowClick ? 0 : undefined}
            onClick={onRowClick ? () => { onRowClick(row); } : undefined}
            onKeyDown={
              onRowClick
                ? (e) => {
                    if (e.target !== e.currentTarget || (e.key !== "Enter" && e.key !== " ")) return;
                    e.preventDefault();
                    onRowClick(row);
                  }
                : undefined
            }
          >
            {columns.map((c) => (
              <td key={c.key}>{c.render(row)}</td>
            ))}
            {onRowClick && (
              <td className="fort-table__chevron" aria-hidden="true">
                ›
              </td>
            )}
          </tr>
        ))}
      </tbody>
    </table>
  );
}
