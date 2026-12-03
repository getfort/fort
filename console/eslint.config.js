import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

/**
 * CON-010 (design/17 §3.8): API text is rendered only as React text nodes. These bans keep
 * markup, inline styles and browser-formatted attributes out of the console's own code.
 * tests/con_010_eslint_bans_inner_html.test.ts checks each one.
 *
 * @type {Record<string, ["error", ...unknown[]]>}
 */
export const textOnlyRules = {
  "no-restricted-syntax": [
    "error",
    {
      selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
      message: "CON-010: dangerouslySetInnerHTML is banned; render API text as text.",
    },
    {
      selector: "JSXAttribute[name.name='style']",
      message: "CON-010/CON-005: inline styles are banned (CSP style-src 'self'); use a class.",
    },
    {
      selector: "JSXOpeningElement[name.name=/^[a-z]/] > JSXAttribute[name.name='title']",
      message: "CON-010: no title attributes on DOM elements; show the text instead.",
    },
    {
      selector: "AssignmentExpression > MemberExpression.left[property.name=/^(innerHTML|outerHTML)$/]",
      message: "CON-010: writing innerHTML or outerHTML is banned.",
    },
    {
      selector: "CallExpression[callee.property.name=/^(insertAdjacentHTML|createContextualFragment)$/]",
      message: "CON-010: HTML parsing APIs are banned.",
    },
  ],
  "no-restricted-properties": [
    "error",
    { object: "document", property: "write", message: "CON-010: document.write is banned." },
    { object: "document", property: "writeln", message: "CON-010: document.writeln is banned." },
  ],
};

/**
 * CON-001, CON-005: the demo (`src/demo/**`), which completes step-ups by itself, is reachable
 * only from `main.tsx`, which loads it in demo mode, and from the demo itself. A production build
 * drops it, and no page can import it.
 * tests/demo_import_lint.test.ts checks it.
 *
 * @type {Record<string, ["error", ...unknown[]]>}
 */
export const demoImportRule = {
  "no-restricted-imports": [
    "error",
    { patterns: [{ regex: "(^|/)demo(/|$)", message: "CON-001: only main.tsx and src/demo/** may import the demo." }] },
  ],
};

export default tseslint.config(
  { ignores: ["dist/**", "node_modules/**", "src/gen/**"] },
  js.configs.recommended,
  {
    files: ["**/*.{ts,tsx}"],
    extends: [...tseslint.configs.strictTypeChecked],
    languageOptions: {
      parserOptions: { project: ["./tsconfig.test.json", "./tsconfig.node.json"], tsconfigRootDir: import.meta.dirname },
      globals: { ...globals.browser },
    },
    plugins: { "react-hooks": reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      ...textOnlyRules,
      "@typescript-eslint/restrict-template-expressions": ["error", { allowNumber: true }],
    },
  },
  {
    files: ["src/**/*.{ts,tsx}"],
    ignores: ["src/main.tsx", "src/demo/**"],
    rules: demoImportRule,
  },
  {
    files: ["tests/**/*.{ts,tsx}"],
    rules: { "@typescript-eslint/no-non-null-assertion": "off" },
  },
  {
    files: ["*.js"],
    languageOptions: { globals: { ...globals.node } },
    rules: textOnlyRules,
  },
);
