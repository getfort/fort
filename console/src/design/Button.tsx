import type { ButtonHTMLAttributes, ReactNode } from "react";

/** Props of [`Button`]. `danger` is the red-outlined stop style. */
export interface ButtonProps
  extends Omit<
    ButtonHTMLAttributes<HTMLButtonElement>,
    // No inline style, and no attribute the browser formats or follows (CON-010, design/17 §3.8).
    "className" | "style" | "title" | "formAction" | "formMethod" | "formTarget" | "dangerouslySetInnerHTML"
  > {
  readonly variant?: "primary" | "secondary" | "ghost" | "danger" | "danger-solid";
  readonly size?: "sm" | "md";
  readonly icon?: ReactNode;
  readonly children?: ReactNode;
}

/** A button. Its label is text from the console, never from the API. */
export function Button({ variant = "secondary", size = "md", icon, children, type = "button", ...rest }: ButtonProps) {
  return (
    <button type={type} className={`fort-btn fort-btn--${variant} fort-btn--${size}`} {...rest}>
      {icon !== undefined && <span className="fort-btn__icon" aria-hidden="true">{icon}</span>}
      {children}
    </button>
  );
}
