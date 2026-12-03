import "./approvals-kit.css";

/** Props of [`CodeBlock`]. `text` may be API text: it is rendered as text only (CON-010). */
export interface CodeBlockProps {
  readonly text: string;
  /** Names the block for screen readers. */
  readonly label: string;
}

/** Numbered lines of text in the dark code panel. Nothing in `text` is parsed or linked. */
export function CodeBlock({ text, label }: CodeBlockProps) {
  const lines = text.split("\n");
  return (
    <pre className="fort-code" aria-label={label}>
      <code>
        {lines.map((line, i) => (
          // Lines have no identity beyond their position.
          <span key={i} className="fort-code__line">
            <span className="fort-code__no" aria-hidden="true">
              {i + 1}
            </span>
            <span className="fort-code__text">{line}</span>
          </span>
        ))}
      </code>
    </pre>
  );
}
