import type { Finding } from "@/api/contract";

import { ReconciliationInfo } from "./reconciliation";
import { SeverityScale } from "./severity";

export interface LedgerFilter {
  severities?: readonly string[];
  states?: readonly string[];
  tools?: readonly string[];
  text?: string;
  needsReview?: boolean;
}

export type DisagreementReason = "conflict" | "disputed" | "provider_disputes" | "changed_after_reveal" | "agreement_bias";

export const REASON_TEXT: Record<DisagreementReason, string> = {
  conflict: "Conflict between the measured result and the model",
  disputed: "A model disputes the measured result",
  provider_disputes: "A provider disputes it",
  changed_after_reveal: "A provider changed its view after seeing the measured result",
  agreement_bias: "A provider may only be agreeing with the measured result",
};

/** Lower-case, compatibility-normalised text, so "ＣＶＥ" finds "CVE". */
function fold(text: string): string {
  return text.normalize("NFKC").toLowerCase();
}

/**
 * A read-only view over a run's findings for the ledger: filtering, the default order
 * and the disagreement list. Order follows deterministic severity, never model
 * confidence (spec section 5.3).
 */
export class LedgerView {
  readonly findings: readonly Finding[];

  constructor(findings: readonly Finding[]) {
    this.findings = findings;
  }

  filter(filter: LedgerFilter): LedgerView {
    const severities = filter.severities?.length ? new Set(filter.severities) : null;
    const states = filter.states?.length ? new Set(filter.states) : null;
    const tools = filter.tools?.length ? new Set(filter.tools) : null;
    const needle = filter.text ? fold(filter.text.trim()) : "";
    return new LedgerView(
      this.findings.filter(
        (finding) =>
          (!severities || severities.has(SeverityScale.of(finding.severity).key)) &&
          (!states || states.has(finding.state)) &&
          (!tools || tools.has(finding.tool)) &&
          (!filter.needsReview || finding.needs_review) &&
          (!needle || LedgerView.haystack(finding).includes(needle)),
      ),
    );
  }

  /** Severity first, then the states that need a person, then tool and subject. */
  sorted(): Finding[] {
    return [...this.findings].sort(
      (a, b) =>
        SeverityScale.compare(a.severity, b.severity) ||
        ReconciliationInfo.of(a.state).order - ReconciliationInfo.of(b.state).order ||
        a.tool.localeCompare(b.tool) ||
        a.subject.localeCompare(b.subject) ||
        a.fingerprint.localeCompare(b.fingerprint),
    );
  }

  /** How many findings there are per state, for the tab badges and filters. */
  counts(): Record<string, number> {
    const counts: Record<string, number> = {};
    for (const finding of this.findings) counts[finding.state] = (counts[finding.state] ?? 0) + 1;
    return counts;
  }

  tools(): string[] {
    return [...new Set(this.findings.map((finding) => finding.tool))].sort();
  }

  /** Findings where the measured result and a model do not simply agree, in ledger order. */
  disagreements(): Finding[] {
    return this.sorted().filter((finding) => LedgerView.reasons(finding).length > 0);
  }

  /** Why a finding counts as a disagreement; empty when it does not. Each reason appears once. */
  static reasons(finding: Finding): DisagreementReason[] {
    const reasons = new Set<DisagreementReason>();
    if (finding.state === "CONFLICT") reasons.add("conflict");
    if (finding.state === "DET_DISPUTED") reasons.add("disputed");
    for (const view of finding.llm_views ?? []) {
      if (view.stance === "DISPUTE" && finding.state !== "DET_DISPUTED") reasons.add("provider_disputes");
      if (view.changed_from_blind) reasons.add("changed_after_reveal");
      if (view.possible_sycophancy) reasons.add("agreement_bias");
    }
    return [...reasons];
  }

  private static haystack(finding: Finding): string {
    return fold(
      [finding.title, finding.subject, finding.rule_id ?? "", finding.cwe ?? "", ...(finding.cves ?? []), finding.fingerprint, finding.tool].join(
        "\n",
      ),
    );
  }
}
