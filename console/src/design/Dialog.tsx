import { type ReactNode, useEffect, useId, useRef } from "react";
import { createPortal } from "react-dom";

/** Props of [`Dialog`]. `title` and `eyebrow` are rendered as text only (CON-010). */
export interface DialogProps {
  readonly open: boolean;
  readonly title: string;
  readonly eyebrow?: string;
  readonly tone?: "default" | "danger";
  readonly icon?: ReactNode;
  readonly onClose: () => void;
  readonly children: ReactNode;
  readonly footer?: ReactNode;
}

/** The stop control, which stays reachable while any dialog is open (design/17 §3.5). */
const STOP_CONTROL_SELECTOR = "[data-fort-stop]";

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * A dialog over a backdrop. Deliberately not `showModal()`: a native modal dialog makes the
 * rest of the page inert, which would disable the Stop… button (design/17 §3.5). For the same
 * reason it has no `aria-modal`, which tells screen readers to hide everything outside it: the
 * stop control must stay reachable. Nothing in the shell is ever made `inert` or `aria-hidden`;
 * the stop control sits above the backdrop and is part of the dialog's Tab ring.
 */
export function Dialog({ open, title, eyebrow, tone = "default", icon, onClose, children, footer }: DialogProps) {
  const titleId = useId();
  const panel = useRef<HTMLDivElement>(null);
  const opener = useRef<Element | null>(null);
  const closeRef = useRef(onClose);
  useEffect(() => {
    closeRef.current = onClose;
  });

  useEffect(() => {
    if (!open) return;
    opener.current = document.activeElement;
    const first = panel.current?.querySelector<HTMLElement>(FOCUSABLE);
    (first ?? panel.current)?.focus();
    // Keys are handled on the document, so Escape and Tab still work when focus is on the stop
    // control, which sits outside the panel. Only the topmost dialog answers.
    const onKeyDown = (e: KeyboardEvent) => {
      const layers = document.querySelectorAll(".fort-dialog");
      if (panel.current === null || layers[layers.length - 1] !== panel.current) return;
      if (e.key === "Escape") {
        e.preventDefault();
        closeRef.current();
        return;
      }
      if (e.key !== "Tab") return;
      const inside = Array.from(panel.current.querySelectorAll<HTMLElement>(FOCUSABLE));
      const stop = document.querySelector<HTMLElement>(STOP_CONTROL_SELECTOR);
      const ring = stop ? [...inside, stop] : inside;
      const at = ring.indexOf(document.activeElement as HTMLElement);
      const next = e.shiftKey ? (at <= 0 ? ring.length - 1 : at - 1) : at === -1 || at === ring.length - 1 ? 0 : at + 1;
      const target = ring[next];
      if (target === undefined) return;
      e.preventDefault();
      target.focus();
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      if (opener.current instanceof HTMLElement) opener.current.focus();
    };
  }, [open]);

  if (!open) return null;

  return createPortal(
    <div className="fort-dialog-layer">
      <div className="fort-dialog-backdrop" aria-hidden="true" />
      <div
        ref={panel}
        role="dialog"
        aria-labelledby={titleId}
        tabIndex={-1}
        className={`fort-dialog fort-dialog--${tone}`}
      >
        <header className="fort-dialog__head">
          {icon !== undefined && <span className="fort-dialog__icon" aria-hidden="true">{icon}</span>}
          <div className="fort-dialog__titles">
            {eyebrow !== undefined && <div className="fort-dialog__eyebrow">{eyebrow}</div>}
            <h2 id={titleId} className="fort-dialog__title">
              {title}
            </h2>
          </div>
          <button type="button" className="fort-dialog__close" aria-label="Close" onClick={onClose}>
            ×
          </button>
        </header>
        <div className="fort-dialog__body">{children}</div>
        {footer !== undefined && <footer className="fort-dialog__foot">{footer}</footer>}
      </div>
    </div>,
    document.body,
  );
}
