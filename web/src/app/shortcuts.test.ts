import { describe, expect, it, vi } from "vitest";

import { ShortcutRegistry } from "./shortcuts";

function key(k: string, init: KeyboardEventInit = {}, target?: HTMLElement): KeyboardEvent {
  const event = new KeyboardEvent("keydown", { key: k, cancelable: true, bubbles: true, ...init });
  if (target) Object.defineProperty(event, "target", { value: target });
  return event;
}

describe("ShortcutRegistry", () => {
  it("runs a single-key shortcut", () => {
    const registry = new ShortcutRegistry();
    const run = vi.fn();
    registry.register("?", "Help", run);
    const event = key("?");
    expect(registry.handle(event)).toBe(true);
    expect(run).toHaveBeenCalledOnce();
    expect(event.defaultPrevented).toBe(true);
  });

  it("runs a g-sequence within the time limit", () => {
    let now = 0;
    const registry = new ShortcutRegistry({ now: () => now });
    const runs = vi.fn();
    registry.register("g r", "Runs", runs);
    registry.handle(key("g"));
    now = 400;
    registry.handle(key("r"));
    expect(runs).toHaveBeenCalledOnce();
  });

  it("drops a sequence whose second key comes too late", () => {
    let now = 0;
    const registry = new ShortcutRegistry({ now: () => now });
    const runs = vi.fn();
    registry.register("g r", "Runs", runs);
    registry.handle(key("g"));
    now = 1500;
    registry.handle(key("r"));
    expect(runs).not.toHaveBeenCalled();
  });

  it("ignores keys typed into text fields but not Escape or Ctrl+K", () => {
    const registry = new ShortcutRegistry();
    const help = vi.fn();
    const palette = vi.fn();
    const close = vi.fn();
    registry.register("?", "Help", help);
    registry.register("mod+k", "Palette", palette);
    registry.register("Escape", "Close", close);
    const input = document.createElement("input");
    const textarea = document.createElement("textarea");
    const editable = document.createElement("div");
    editable.contentEditable = "true";
    Object.defineProperty(editable, "isContentEditable", { value: true });
    for (const target of [input, textarea, editable]) registry.handle(key("?", {}, target));
    registry.handle(key("k", { ctrlKey: true }, input));
    registry.handle(key("Escape", {}, input));
    expect(help).not.toHaveBeenCalled();
    expect(palette).toHaveBeenCalledOnce();
    expect(close).toHaveBeenCalledOnce();
  });

  it("still works on a focused checkbox", () => {
    const registry = new ShortcutRegistry();
    const help = vi.fn();
    registry.register("?", "Help", help);
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    registry.handle(key("?", {}, checkbox));
    expect(help).toHaveBeenCalledOnce();
  });

  it("turns off character-only shortcuts but keeps modifier ones (WCAG 2.1.4)", () => {
    const registry = new ShortcutRegistry({ singleKeysEnabled: () => false });
    const single = vi.fn();
    const sequence = vi.fn();
    const palette = vi.fn();
    registry.register("j", "Next", single);
    registry.register("g r", "Runs", sequence);
    registry.register("mod+k", "Palette", palette);
    registry.handle(key("j"));
    registry.handle(key("g"));
    registry.handle(key("r"));
    registry.handle(key("k", { metaKey: true }));
    expect(single).not.toHaveBeenCalled();
    expect(sequence).not.toHaveBeenCalled();
    expect(palette).toHaveBeenCalledOnce();
  });

  it("lets the newest registration win and unregisters cleanly", () => {
    const registry = new ShortcutRegistry();
    const older = vi.fn();
    const newer = vi.fn();
    registry.register("j", "Old", older);
    const off = registry.register("j", "New", newer);
    registry.handle(key("j"));
    expect(newer).toHaveBeenCalledOnce();
    off();
    registry.handle(key("j"));
    expect(older).toHaveBeenCalledOnce();
  });

  it("ignores Alt combinations, bare modifiers and IME composition", () => {
    const registry = new ShortcutRegistry();
    const run = vi.fn();
    registry.register("j", "Next", run);
    expect(registry.handle(key("j", { altKey: true }))).toBe(false);
    expect(registry.handle(key("Shift"))).toBe(false);
    expect(registry.handle(key("j", { isComposing: true }))).toBe(false);
    expect(run).not.toHaveBeenCalled();
  });

  it("lists each key combination once", () => {
    const registry = new ShortcutRegistry();
    registry.register("j", "A", () => undefined);
    registry.register("j", "B", () => undefined);
    registry.register("k", "C", () => undefined);
    expect(registry.list().map((s) => s.keys)).toEqual(["j", "k"]);
  });
});
