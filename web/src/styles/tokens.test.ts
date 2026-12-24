import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

// Build the path from this file's own location. `new URL("./tokens.css", import.meta.url)` would
// use jsdom's URL class in this environment, which node:url refuses to turn into a path.
const css = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "tokens.css"), "utf8");

/** Pull `--name: #hex;` pairs out of the block that starts with the given selector. */
function themeTokens(selector: string): Record<string, string> {
  const start = css.indexOf(selector);
  if (start < 0) throw new Error(`no block for ${selector}`);
  const block = css.slice(start, css.indexOf("}", start));
  const tokens: Record<string, string> = {};
  for (const match of block.matchAll(/--([a-z-]+):\s*(#[0-9a-f]{6})\s*;/gi)) {
    tokens[match[1]!] = match[2]!.toLowerCase();
  }
  return tokens;
}

/** WCAG 2 relative luminance of a #rrggbb colour. */
function luminance(hex: string): number {
  const channels = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  const [r, g, b] = channels.map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi! + 0.05) / (lo! + 0.05);
}

const NEUTRAL = ["paper", "sheet", "wash", "ink", "graphite", "rule", "edge", "primary", "primary-ink", "iso-top", "iso-front", "iso-side"];
const LEVELS = ["info", "low", "medium", "high", "critical"];
const COLOURED = [...LEVELS.map((level) => `sev-${level}`), "st-running", "st-ok", "st-warn", "st-fail"];
const TEXT = ["ink", "graphite", ...COLOURED];
const FILLS = LEVELS.map((level) => `fill-${level}`);
const THEMES = { light: themeTokens(":root"), dark: themeTokens('html[data-theme="dark"]') };

describe.each(Object.entries(THEMES))("%s theme", (_name, t) => {
  it("defines every token the UI uses", () => {
    for (const key of [...NEUTRAL, ...COLOURED, ...FILLS]) expect(t[key], key).toMatch(/^#[0-9a-f]{6}$/);
  });

  it("is black and white: every surface, line and button is a pure grey", () => {
    for (const key of NEUTRAL) {
      const hex = t[key]!;
      expect([hex.slice(3, 5), hex.slice(5, 7)], key).toEqual([hex.slice(1, 3), hex.slice(1, 3)]);
    }
  });

  it.each(TEXT)("%s text reads at AA on paper and sheet", (key) => {
    expect(contrast(t[key]!, t.paper!)).toBeGreaterThanOrEqual(4.5);
    expect(contrast(t[key]!, t.sheet!)).toBeGreaterThanOrEqual(4.5);
  });

  it.each(TEXT)("%s text stays readable on the selected-row wash", (key) => {
    expect(contrast(t[key]!, t.wash!)).toBeGreaterThanOrEqual(4.5);
  });

  it("keeps button text readable on the primary fill", () => {
    expect(contrast(t["primary-ink"]!, t.primary!)).toBeGreaterThanOrEqual(4.5);
  });

  it.each(["edge", "ink", ...FILLS])("%s stands 3:1 against the page (WCAG 1.4.11)", (key) => {
    expect(contrast(t[key]!, t.paper!)).toBeGreaterThanOrEqual(3);
    expect(contrast(t[key]!, t.sheet!)).toBeGreaterThanOrEqual(3);
  });
});
