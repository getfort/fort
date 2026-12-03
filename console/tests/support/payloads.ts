// Hostile strings for CON-010 (design/17 C-18): markup, an event handler, and a bidi override.
export const PAYLOADS = ["<b>x</b>", "<img src=x onerror=alert(1)>", "‮evil‬"] as const;

/** Asserts `root` shows `payload` as literal text and created no element from it. */
export function expectLiteral(root: ParentNode & { textContent: string | null }, payload: string): void {
  if (!(root.textContent ?? "").includes(payload)) {
    throw new Error(`payload not shown literally: ${JSON.stringify(payload)}`);
  }
  if (root.querySelector("b, img, [onerror]") !== null) {
    throw new Error(`payload created an element: ${JSON.stringify(payload)}`);
  }
}
