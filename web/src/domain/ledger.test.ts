import { describe, expect, it } from "vitest";

import { HYPOTHESES, LEDGER, makeFinding } from "@/mocks/fixtures";

import { LedgerView } from "./ledger";

describe("LedgerView", () => {
  const view = new LedgerView(LEDGER);

  it("sorts by severity, then the states that need a person", () => {
    const order = view.sorted().map((f) => [f.severity, f.state]);
    expect(order[0]).toEqual([4, "CONFLICT"]);
    expect(order[1]).toEqual([3, "DET_DISPUTED"]);
    expect(order[2]).toEqual([3, "AGREE"]);
    expect(order.at(-1)![0]).toBe(1);
  });

  it("never sorts by model confidence", () => {
    const a = makeFinding({ fingerprint: "a", tool: "t", subject: "s", title: "a", state: "AGREE", severity: 2 });
    const confident = { ...a, fingerprint: "b", confidence: { ...a.confidence, llm_verbalized: 1 } };
    const unsure = { ...a, fingerprint: "c", confidence: { ...a.confidence, llm_verbalized: 0 } };
    expect(new LedgerView([unsure, confident]).sorted().map((f) => f.fingerprint)).toEqual(["b", "c"]);
  });

  it("filters by severity name, state, tool and review flag", () => {
    expect(view.filter({ severities: ["critical"] }).findings).toHaveLength(1);
    expect(view.filter({ states: ["DET_ONLY"] }).findings).toHaveLength(2);
    expect(view.filter({ tools: ["tls"] }).findings).toHaveLength(2);
    expect(view.filter({ needsReview: true }).findings).toHaveLength(2);
    expect(view.filter({ severities: [], states: [], tools: [] }).findings).toHaveLength(LEDGER.length);
  });

  it.each([
    ["CVE-2023-38408", 1],
    ["ＣＶＥ-2023", 1],
    ["cwe-327", 1],
    ["example.com", 5],
    ["4be1c09a", 1],
    ["   tls.protocol   ", 1],
    ["no such thing", 0],
  ])("text filter %j matches %i", (text, count) => {
    expect(view.filter({ text }).findings).toHaveLength(count);
  });

  it("handles an empty ledger", () => {
    const empty = new LedgerView([]);
    expect(empty.sorted()).toEqual([]);
    expect(empty.disagreements()).toEqual([]);
    expect(empty.counts()).toEqual({});
  });

  it("counts per state", () => {
    expect(view.counts()).toEqual({ AGREE: 2, CONFLICT: 1, DET_DISPUTED: 1, DET_ONLY: 2, LLM_ONLY_SUPPORTED: 1 });
  });

  it("lists the disagreements and why, each reason once", () => {
    const found = view.disagreements();
    expect(found.map((f) => f.state)).toEqual(["CONFLICT", "DET_DISPUTED"]);
    expect(LedgerView.reasons(found[0]!)).toEqual(["conflict", "provider_disputes", "changed_after_reveal", "agreement_bias"]);
    expect(LedgerView.reasons(found[1]!)).toEqual(["disputed"]);
  });

  it("does not treat a hypothesis without dispute as a disagreement", () => {
    expect(new LedgerView(HYPOTHESES).disagreements()).toEqual([]);
  });

  it("survives a finding without llm_views", () => {
    const bare = { ...LEDGER[0]!, llm_views: undefined as never };
    expect(LedgerView.reasons(bare)).toEqual([]);
  });

  it("sorts 10 000 findings in well under a second", () => {
    const many = Array.from({ length: 10_000 }, (_, i) =>
      makeFinding({
        fingerprint: i.toString(16).padStart(16, "0"),
        tool: ["tls", "dns", "nmap"][i % 3]!,
        subject: `host-${i}.example.com`,
        title: `Finding ${i}`,
        state: (["AGREE", "DET_ONLY", "CONFLICT"] as const)[i % 3]!,
        severity: (i % 5) as 0 | 1 | 2 | 3 | 4,
      }),
    );
    const started = performance.now();
    const sorted = new LedgerView(many).sorted();
    expect(performance.now() - started).toBeLessThan(1000);
    expect(sorted[0]!.severity).toBe(4);
  });
});
