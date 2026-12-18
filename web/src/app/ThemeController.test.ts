import { describe, expect, it } from "vitest";

import { ThemeController } from "./ThemeController";

/** A matchMedia stand-in whose answer the test can flip. */
function fakeMedia(initiallyDark: boolean) {
  const listeners = new Set<() => void>();
  const list = {
    matches: initiallyDark,
    addEventListener: (_: string, fn: () => void) => listeners.add(fn),
    removeEventListener: (_: string, fn: () => void) => listeners.delete(fn),
  } as unknown as MediaQueryList & { matches: boolean };
  return {
    lookup: () => list,
    flip(dark: boolean) {
      (list as { matches: boolean }).matches = dark;
      listeners.forEach((fn) => fn());
    },
    listeners,
  };
}

describe("ThemeController", () => {
  it("defaults to the system theme", () => {
    const media = fakeMedia(true);
    const theme = new ThemeController(document.createElement("html"), window.localStorage, media.lookup);
    expect(theme.get()).toBe("system");
    expect(theme.resolved()).toBe("dark");
  });

  it("applies and remembers an explicit choice", () => {
    const root = document.createElement("html");
    const theme = new ThemeController(root, window.localStorage, fakeMedia(true).lookup);
    theme.set("light");
    expect(root.getAttribute("data-theme")).toBe("light");
    expect(window.localStorage.getItem("gva.theme")).toBe("light");
    expect(new ThemeController(root, window.localStorage, fakeMedia(true).lookup).get()).toBe("light");
  });

  it("follows the system live while set to system, and stops when told", () => {
    const root = document.createElement("html");
    const media = fakeMedia(false);
    const theme = new ThemeController(root, window.localStorage, media.lookup);
    theme.apply();
    const stop = theme.watch();
    media.flip(true);
    expect(root.getAttribute("data-theme")).toBe("dark");
    stop();
    expect(media.listeners.size).toBe(0);
  });

  it("ignores system changes when a theme is chosen", () => {
    const root = document.createElement("html");
    const media = fakeMedia(false);
    const theme = new ThemeController(root, window.localStorage, media.lookup);
    theme.set("light");
    theme.watch();
    media.flip(true);
    expect(root.getAttribute("data-theme")).toBe("light");
  });

  it.each(["purple", "", "DARK", "null"])("falls back to system for a stored %j", (stored) => {
    window.localStorage.setItem("gva.theme", stored);
    expect(new ThemeController(document.createElement("html"), window.localStorage, fakeMedia(false).lookup).get()).toBe("system");
  });

  it("works with no storage and no matchMedia", () => {
    const root = document.createElement("html");
    const theme = new ThemeController(root, null, null);
    theme.set("dark");
    expect(theme.get()).toBe("system");
    expect(theme.resolved()).toBe("light");
    expect(theme.watch()).toBeTypeOf("function");
  });
});
