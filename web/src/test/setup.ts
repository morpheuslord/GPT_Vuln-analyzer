import "@testing-library/jest-dom/vitest";

import { cleanup, configure } from "@testing-library/react";
import { afterEach } from "vitest";

// findBy and waitFor give up after 1 s by default. The first test in a file also loads the view's
// code, and on a busy CI runner that alone can take longer, so a correct test timed out. They still
// return as soon as the element appears; only a real failure waits the full 5 s.
configure({ asyncUtilTimeout: 5000 });

afterEach(() => {
  cleanup();
  window.sessionStorage.clear();
  window.localStorage.clear();
});

// jsdom lacks a few browser APIs the app uses; these stand-ins behave like the real ones
// closely enough for component tests.
if (typeof HTMLDialogElement !== "undefined" && !HTMLDialogElement.prototype.showModal) {
  HTMLDialogElement.prototype.showModal = function showModal(this: HTMLDialogElement) {
    this.setAttribute("open", "");
  };
  HTMLDialogElement.prototype.close = function close(this: HTMLDialogElement) {
    if (!this.hasAttribute("open")) return;
    this.removeAttribute("open");
    this.dispatchEvent(new Event("close"));
  };
}
if (!Element.prototype.scrollIntoView) Element.prototype.scrollIntoView = () => undefined;
// jsdom has no scrolling; the virtual list only needs the call to exist.
if (!Element.prototype.scrollTo) Element.prototype.scrollTo = function scrollTo() {} as typeof Element.prototype.scrollTo;
// jsdom lays nothing out, so every element measures 0x0 and the virtual findings list would
// render no rows at all. The virtualizer reads the scroller's client size, so give elements the
// size of a real scroller; tests that need other sizes can still override these.
Object.defineProperty(HTMLElement.prototype, "clientHeight", { configurable: true, get: () => 640 });
Object.defineProperty(HTMLElement.prototype, "clientWidth", { configurable: true, get: () => 960 });
if (typeof globalThis.ResizeObserver === "undefined") {
  globalThis.ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  } as unknown as typeof ResizeObserver;
}
// jsdom answers media queries as a reader who allows motion, but it lays nothing out. GSAP then
// takes an animated element for a hidden one and moves it in the page to measure it, which drops
// focus halfway through a test. So the tests ask for less motion; Playwright covers motion itself.
const matchMedia = window.matchMedia.bind(window);
window.matchMedia = (query: string) =>
  matchMedia(query.replace(/\(prefers-reduced-motion:\s*([\w-]+)\)/g, (_match, value: string) => (value === "reduce" ? "all" : "not all")));
