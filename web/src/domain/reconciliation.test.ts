import { describe, expect, it } from "vitest";

import { ReconciliationInfo } from "./reconciliation";

const ALL = ["AGREE", "DET_ONLY", "DET_DISPUTED", "LLM_ONLY_SUPPORTED", "LLM_ONLY_UNVERIFIED", "CONFLICT"];

describe("ReconciliationInfo", () => {
  it("knows exactly the six states of the contract", () => {
    expect([...ReconciliationInfo.KNOWN].sort()).toEqual([...ALL].sort());
  });

  it("gives every state a distinct seal shape", () => {
    const shapes = ALL.map((state) => JSON.stringify(ReconciliationInfo.of(state).seal));
    expect(new Set(shapes).size).toBe(ALL.length);
  });

  it("gates exactly the states spec section 7 counts", () => {
    const gating = ALL.filter((state) => ReconciliationInfo.of(state).gates);
    expect(gating.sort()).toEqual(["AGREE", "DET_DISPUTED", "DET_ONLY", "LLM_ONLY_SUPPORTED"]);
  });

  it("marks only LLM_ONLY_UNVERIFIED as a hypothesis", () => {
    expect(ALL.filter((state) => ReconciliationInfo.of(state).isHypothesis)).toEqual(["LLM_ONLY_UNVERIFIED"]);
  });

  it("puts conflicts first", () => {
    const ordered = [...ALL].sort((a, b) => ReconciliationInfo.of(a).order - ReconciliationInfo.of(b).order);
    expect(ordered[0]).toBe("CONFLICT");
    expect(ordered.at(-1)).toBe("LLM_ONLY_UNVERIFIED");
  });

  it.each(["SOMETHING_NEW", "agree", "", null, undefined, 3, "__proto__", "constructor", "toString"])(
    "renders %j as an unknown state without crashing",
    (value) => {
      const info = ReconciliationInfo.of(value);
      expect(info.known).toBe(false);
      expect(info.label).toBe("Unknown state");
      expect(info.gates).toBe(false);
      expect(info.seal).toEqual({ left: "empty", right: "empty", split: false });
    },
  );

  it("keeps the server's value for an unknown state so it can be shown", () => {
    expect(ReconciliationInfo.of("SOMETHING_NEW").state).toBe("SOMETHING_NEW");
  });
});
