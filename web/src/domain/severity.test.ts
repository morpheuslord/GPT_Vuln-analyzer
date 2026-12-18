import { describe, expect, it } from "vitest";

import { SeverityScale } from "./severity";

describe("SeverityScale", () => {
  it.each([
    [0, "info"],
    [1, "low"],
    [2, "medium"],
    [3, "high"],
    [4, "critical"],
  ])("maps %i to %s", (value, key) => {
    expect(SeverityScale.of(value).key).toBe(key);
    expect(SeverityScale.of(value).rank).toBe(value);
  });

  it.each(["HIGH", "high", " High ", "HIGH "])("accepts the name %j", (name) => {
    expect(SeverityScale.of(name).key).toBe("high");
  });

  it.each([5, -1, 2.5, NaN, Infinity, null, undefined, true, "", "severe", {}, [], "__proto__"])(
    "treats %j as unknown",
    (value) => {
      const level = SeverityScale.of(value);
      expect(level.key).toBe("unknown");
      expect(level.rank).toBe(-1);
      expect(level.label).toBe("Unknown");
    },
  );

  it("sorts most severe first and unknown last", () => {
    const values = [1, 5, 4, 0, "medium", null, 3];
    expect([...values].sort(SeverityScale.compare)).toEqual([4, 3, "medium", 1, 0, 5, null]);
  });
});
