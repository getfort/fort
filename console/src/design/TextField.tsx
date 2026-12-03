import { useId } from "react";

/** Props of [`TextField`]. `label`, `hint` and `error` are rendered as text only (CON-010). */
export interface TextFieldProps {
  readonly label: string;
  readonly hint?: string;
  readonly value: string;
  readonly onChange: (value: string) => void;
  readonly error?: string;
  readonly multiline?: boolean;
  readonly maxLength?: number;
  readonly mono?: boolean;
  readonly placeholder?: string;
  readonly autoFocus?: boolean;
}

/** A labelled input or textarea, with a character count when `maxLength` is set. */
export function TextField(props: TextFieldProps) {
  const id = useId();
  const { label, hint, value, onChange, error, multiline = false, maxLength, mono = false } = props;
  const common = {
    id,
    value,
    className: `fort-field__input${mono ? " fort-field__input--mono" : ""}${error !== undefined ? " fort-field__input--error" : ""}`,
    "aria-invalid": error !== undefined,
    "aria-describedby": error !== undefined ? `${id}-error` : undefined,
    placeholder: props.placeholder,
    autoFocus: props.autoFocus,
    maxLength,
  };
  return (
    <div className="fort-field">
      <label htmlFor={id} className="fort-field__label">
        {label}
        {hint !== undefined && <span className="fort-field__hint"> · {hint}</span>}
      </label>
      {multiline ? (
        <textarea {...common} rows={3} onChange={(e) => { onChange(e.target.value); }} />
      ) : (
        <input {...common} type="text" onChange={(e) => { onChange(e.target.value); }} />
      )}
      <div className="fort-field__foot">
        {error !== undefined && (
          <span id={`${id}-error`} className="fort-field__error">
            {error}
          </span>
        )}
        {maxLength !== undefined && (
          <span className="fort-field__count">
            {value.length} / {maxLength}
          </span>
        )}
      </div>
    </div>
  );
}
