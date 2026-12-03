import "./CommandLine.css";

import { useRef, useState } from "react";

/** Props of [`CommandLine`]. `command` is console text built from API names; rendered as text. */
export interface CommandLineProps {
  readonly command: string;
  /** What the command does, for screen readers and the copy button. */
  readonly label: string;
}

/** A shell command to run elsewhere, with a copy button. Never holds a secret value (D4). */
export function CommandLine({ command, label }: CommandLineProps) {
  const code = useRef<HTMLElement>(null);
  const [note, setNote] = useState<"" | "copied" | "select">("");
  const selectText = () => {
    const el = code.current;
    const selection = window.getSelection();
    if (el === null || selection === null) return;
    const range = document.createRange();
    range.selectNodeContents(el);
    selection.removeAllRanges();
    selection.addRange(range);
    setNote("select");
  };
  const copy = () => {
    // Absent outside secure contexts and in some embedded browsers.
    const clipboard = (navigator as Partial<Navigator>).clipboard;
    if (clipboard === undefined) {
      selectText();
      return;
    }
    clipboard.writeText(command).then(
      () => {
        setNote("copied");
      },
      selectText,
    );
  };
  return (
    <div className="fort-cmd">
      <span className="fort-cmd__prompt" aria-hidden="true">
        $
      </span>
      <code ref={code} className="fort-cmd__text">
        {command}
      </code>
      <button type="button" className="fort-cmd__copy" onClick={copy}>
        {note === "copied" ? "Copied" : "Copy"}
        <span className="visually-hidden"> {label}</span>
      </button>
      {note === "select" && <span className="fort-cmd__note">Selected: press ⌘C or Ctrl+C</span>}
    </div>
  );
}
