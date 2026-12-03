import { useSessionLifetime } from "../../api/clients.js";
import { type ReactNode, useId } from "react";

import { Button, Dialog, Icon, type IconName, Notice } from "../../design/index.js";
import { useAction } from "./useAction.js";

/** Props of [`Confirm`]. `title`, `eyebrow` and `body` may hold API text: rendered as text. */
export interface ConfirmProps {
  readonly title: string;
  readonly eyebrow: string;
  readonly icon: IconName;
  readonly confirm: string;
  readonly danger?: boolean;
  readonly children: ReactNode;
  /** The write; the dialog closes when it succeeds. */
  readonly action: () => Promise<unknown>;
  readonly onClose: () => void;
}

/** A confirmation for one identity write. Its button is disabled while the call is in flight,
 *  so a double click sends one call; a refusal stays in the dialog in plain words. */
export function Confirm({ title, eyebrow, icon, confirm, danger = false, children, action, onClose }: ConfirmProps) {
  const lifetime = useSessionLifetime();
  const act = useAction(action);
  const submit = async () => {
    if (!lifetime.isCurrent()) return;
    const done = await act.run();
    if (done !== undefined) lifetime.runIfCurrent(onClose);
  };
  return (
    <Dialog
      open
      tone={danger ? "danger" : "default"}
      icon={<Icon name={icon} size={22} />}
      eyebrow={eyebrow}
      title={title}
      onClose={() => { lifetime.runIfCurrent(onClose); }}
      footer={
        <>
          <Button variant="ghost" onClick={() => { lifetime.runIfCurrent(onClose); }}>Cancel</Button>
          <Button variant={danger ? "danger-solid" : "primary"} disabled={act.busy} onClick={() => { void submit(); }}>
            {act.busy ? "Working…" : confirm}
          </Button>
        </>
      }
    >
      <div className="access-confirm">{children}</div>
      {act.error !== undefined && <Notice tone="error">{act.error}</Notice>}
    </Dialog>
  );
}

/** Props of [`Segmented`]. Option labels are the console's own text. */
export interface SegmentedProps<T extends string> {
  readonly label: string;
  readonly value: T;
  readonly options: readonly (readonly [T, string])[];
  readonly onChange: (value: T) => void;
}

/** A row of toggle buttons for a small closed choice. */
export function Segmented<T extends string>({ label, value, options, onChange }: SegmentedProps<T>) {
  return (
    <div className="fort-field">
      <span className="fort-field__label">{label}</span>
      <div className="access-seg" role="group" aria-label={label}>
        {options.map(([v, text]) => (
          <button key={v} type="button" className={`access-seg__opt${v === value ? " access-seg__opt--on" : ""}`} aria-pressed={v === value} onClick={() => { onChange(v); }}>
            {text}
          </button>
        ))}
      </div>
    </div>
  );
}

/** Props of [`Select`]. Option texts may be API text: rendered as text nodes. */
export interface SelectProps {
  readonly label: string;
  readonly value: string;
  readonly options: readonly (readonly [string, string])[];
  readonly onChange: (value: string) => void;
  readonly placeholder: string;
}

/** A labelled native select in the text field's style. */
export function Select({ label, value, options, onChange, placeholder }: SelectProps) {
  const id = useId();
  return (
    <div className="fort-field">
      <label htmlFor={id} className="fort-field__label">{label}</label>
      <select id={id} className="fort-field__input access-select" value={value} onChange={(e) => { onChange(e.target.value); }}>
        <option value="">{placeholder}</option>
        {options.map(([v, text]) => (
          <option key={v} value={v}>{text}</option>
        ))}
      </select>
    </div>
  );
}
