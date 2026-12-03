import "./approvals-kit.css";

import { type KeyboardEvent, useRef } from "react";

import { Badge } from "./Badge.js";

/** One tab of [`Tabs`]. `label` is console text. */
export interface TabItem {
  readonly id: string;
  readonly label: string;
  /** A count badge after the label; hidden at zero. */
  readonly count?: number;
}

/** Props of [`Tabs`]. */
export interface TabsProps {
  readonly label: string;
  readonly tabs: readonly TabItem[];
  readonly active: string;
  readonly onChange: (id: string) => void;
}

/** A tab bar (`role="tablist"`); arrow keys move between tabs. The caller renders the panel. */
export function Tabs({ label, tabs, active, onChange }: TabsProps) {
  const list = useRef<HTMLDivElement>(null);
  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    const at = tabs.findIndex((t) => t.id === active);
    const next = tabs[(at + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
    if (next === undefined) return;
    e.preventDefault();
    onChange(next.id);
    list.current?.querySelector<HTMLElement>(`[data-tab="${next.id}"]`)?.focus();
  };
  return (
    <div ref={list} role="tablist" aria-label={label} className="fort-tabs" onKeyDown={onKeyDown}>
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          data-tab={t.id}
          aria-selected={t.id === active}
          tabIndex={t.id === active ? 0 : -1}
          className={t.id === active ? "fort-tabs__tab fort-tabs__tab--active" : "fort-tabs__tab"}
          onClick={() => {
            onChange(t.id);
          }}
        >
          {t.label}
          {t.count !== undefined && <Badge count={t.count} label={t.label} />}
        </button>
      ))}
    </div>
  );
}
