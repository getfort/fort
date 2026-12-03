// contract: CON-010
// The eslint config bans every way to turn a string into markup or an inline style
// (design/17 §3.8), and the real config applies those bans to the console's sources.
import { ESLint, Linter } from "eslint";
import tseslint from "typescript-eslint";
import { describe, expect, it } from "vitest";

import { textOnlyRules } from "../eslint.config.js";

const linter = new Linter({ configType: "flat" });
const config: Linter.Config[] = [
  {
    files: ["**/*.tsx"],
    languageOptions: {
      parser: tseslint.parser,
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
    rules: textOnlyRules,
  },
];

function messages(code: string): string[] {
  return linter.verify(code, config, "probe.tsx").map((m) => m.message);
}

describe("con_010_eslint_bans_inner_html", () => {
  it.each([
    ["dangerouslySetInnerHTML", "const a = <div dangerouslySetInnerHTML={{ __html: s }} />;", "dangerouslySetInnerHTML is banned"],
    ["innerHTML write", "el.innerHTML = s;", "writing innerHTML or outerHTML is banned"],
    ["outerHTML write", "el.outerHTML = s;", "writing innerHTML or outerHTML is banned"],
    ["insertAdjacentHTML", "el.insertAdjacentHTML('beforeend', s);", "HTML parsing APIs are banned"],
    ["createContextualFragment", "range.createContextualFragment(s);", "HTML parsing APIs are banned"],
    ["document.write", "document.write(s);", "document.write is banned"],
    ["style prop", "const a = <div style={{ color: 'red' }} />;", "inline styles are banned"],
    ["title on a DOM element", "const a = <span title={s}>x</span>;", "no title attributes on DOM elements"],
  ])("rejects %s", (_name, code, expected) => {
    const found = messages(code);
    expect(found.some((m) => m.includes(expected))).toBe(true);
  });

  it("accepts text rendered as text, and a title prop on a component", () => {
    expect(messages("const a = <p>{s}</p>; const b = <Card title={s}>x</Card>; el.textContent = s;")).toEqual([]);
  });

  it("the real config applies the bans to the sources", async () => {
    // vitest runs in console/ (vitest.config.ts).
    const eslint = new ESLint({ cwd: process.cwd() });
    const cfg = (await eslint.calculateConfigForFile("src/main.tsx")) as Linter.Config;
    // eslint normalises the severity "error" to 2; the options must be the same.
    for (const rule of ["no-restricted-syntax", "no-restricted-properties"] as const) {
      expect(cfg.rules?.[rule]).toEqual([2, ...(textOnlyRules[rule] ?? []).slice(1)]);
    }
  });
});
