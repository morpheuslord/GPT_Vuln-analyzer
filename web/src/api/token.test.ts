import { describe, expect, it, vi } from "vitest";

import { TokenStore } from "./token";

describe("TokenStore", () => {
  it("round-trips a token through sessionStorage", () => {
    const store = new TokenStore(window.sessionStorage);
    store.set("gva_live_3f9a1c");
    expect(store.get()).toBe("gva_live_3f9a1c");
    expect(window.sessionStorage.getItem("gva.token")).toBe("gva_live_3f9a1c");
  });

  it("trims pasted whitespace around the token", () => {
    const store = new TokenStore(window.sessionStorage);
    store.set("  abc123\n");
    expect(store.get()).toBe("abc123");
  });

  it.each(["", "   ", "a b", "a\nb", "tab\there", "ümlaut", "emoji🙂", "x".repeat(4097)])(
    "refuses %j",
    (value) => {
      const store = new TokenStore(window.sessionStorage);
      expect(() => store.set(value)).toThrow(RangeError);
      expect(store.get()).toBeNull();
    },
  );

  it("never touches localStorage", () => {
    const spy = vi.spyOn(Storage.prototype, "setItem");
    new TokenStore(window.sessionStorage).set("abc");
    for (const call of spy.mock.instances) expect(call).not.toBe(window.localStorage);
    expect(window.localStorage.length).toBe(0);
  });

  it("clears the token", () => {
    const store = new TokenStore(window.sessionStorage);
    store.set("abc");
    store.clear();
    expect(store.get()).toBeNull();
  });

  it("ignores a tampered stored value instead of sending it", () => {
    window.sessionStorage.setItem("gva.token", "has space");
    expect(new TokenStore(window.sessionStorage).get()).toBeNull();
  });

  it("works without any storage (privacy modes)", () => {
    const store = new TokenStore(null);
    store.set("abc");
    expect(store.get()).toBeNull();
    expect(() => store.clear()).not.toThrow();
  });
});
