import "./approvals-kit.css";

/** Props of [`ChoiceCard`]. `title` and `detail` are rendered as text only (CON-010). */
export interface ChoiceCardProps {
  readonly name: string;
  readonly value: string;
  readonly checked: boolean;
  readonly disabled?: boolean;
  readonly title: string;
  readonly detail: string;
  readonly onSelect: (value: string) => void;
}

/** A radio button drawn as a card with a title and a detail line. */
export function ChoiceCard({ name, value, checked, disabled = false, title, detail, onSelect }: ChoiceCardProps) {
  const cls = `fort-choice${checked ? " fort-choice--checked" : ""}${disabled ? " fort-choice--disabled" : ""}`;
  return (
    <label className={cls}>
      <input
        type="radio"
        className="fort-choice__input"
        name={name}
        value={value}
        checked={checked}
        disabled={disabled}
        onChange={() => {
          onSelect(value);
        }}
      />
      <span className="fort-choice__text">
        <span className="fort-choice__title">{title}</span>
        <span className="fort-choice__detail">{detail}</span>
      </span>
    </label>
  );
}
