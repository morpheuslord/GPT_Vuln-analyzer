import axe from "axe-core";
import { expect } from "vitest";

/**
 * Run axe-core on a rendered tree and fail with readable messages. Colour contrast is
 * left to tokens.test.ts and the Playwright run, since jsdom does not compute styles.
 */
export async function expectNoAxeViolations(container: Element): Promise<void> {
  const result = await axe.run(container, {
    rules: { "color-contrast": { enabled: false } },
  });
  const messages = result.violations.map(
    (violation) => `${violation.id}: ${violation.help} (${violation.nodes.map((node) => node.target.join(" ")).join(", ")})`,
  );
  expect(messages).toEqual([]);
}
