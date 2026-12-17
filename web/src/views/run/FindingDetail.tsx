import { useMemo, useState } from "react";

import type { Finding } from "@/api/contract";
import { Ident } from "@/components/Ident";
import { Seal } from "@/components/Seal";
import { SeverityTag } from "@/components/SeverityTag";
import { ReconciliationInfo } from "@/domain/reconciliation";

import { ConfidenceBlock } from "./ConfidenceBlock";
import { EvidenceIndex, EvidenceList } from "./EvidenceList";
import { MeasuredColumn } from "./MeasuredColumn";
import { ModelColumn } from "./ModelColumn";

const VERIFICATION_WORDS: Record<string, string> = {
  VERIFIED: "Verified by a deterministic re-check",
  REFUTED: "Refuted by a deterministic re-check",
  UNVERIFIABLE: "Could not be re-checked",
  NOT_CHECKED: "Not re-checked",
};

interface FindingDetailProps {
  finding: Finding;
  /** Shown above the heading on narrow screens, where the detail replaces the list. */
  onBack?: () => void;
}

/**
 * One finding, measured and model side by side. The heading holds the full title (rows
 * clamp it). Everything from the finding is rendered as isolated text; citing chips jump
 * to the evidence list and light up every other chip with the same ID.
 */
export function FindingDetail({ finding, onBack }: FindingDetailProps) {
  const [highlighted, setHighlighted] = useState<string | null>(null);
  const evidence = useMemo(() => EvidenceIndex.of(finding), [finding]);
  const info = ReconciliationInfo.of(finding.state);

  const cite = (id: string) => {
    setHighlighted(id);
    document.getElementById(EvidenceIndex.anchor(id))?.focus();
  };

  return (
    <article aria-labelledby="finding-heading" className="grid min-w-0 gap-6" data-testid="finding-detail">
      {onBack ? (
        <button type="button" onClick={onBack} className="justify-self-start text-pencil underline underline-offset-[3px] lg:hidden">
          Back to the list
        </button>
      ) : null}
      <header className="grid gap-2">
        <h2 id="finding-heading" tabIndex={-1} className="text-lg font-semibold [overflow-wrap:anywhere] focus-visible:outline-none">
          <bdi>{finding.title}</bdi>
        </h2>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-sm">
          <Seal state={finding.state} withLabel />
          <SeverityTag value={finding.severity} />
          <span className="text-graphite">
            <bdi>{finding.tool}</bdi>
          </span>
          <span className="text-graphite">{VERIFICATION_WORDS[finding.verification] ?? "Re-check status unknown"}</span>
          {finding.needs_review ? <span className="font-medium text-sev-medium">Needs review</span> : null}
        </div>
        <p className="text-sm text-graphite">{info.description}</p>
        <dl className="grid gap-1 text-sm">
          <div className="flex flex-wrap gap-x-2">
            <dt className="text-graphite">Subject</dt>
            <dd className="min-w-0">
              <Ident>{finding.subject}</Ident>
            </dd>
          </div>
          <div className="flex flex-wrap gap-x-2">
            <dt className="text-graphite">Fingerprint</dt>
            <dd>
              <Ident>{finding.fingerprint}</Ident>
            </dd>
          </div>
        </dl>
        {finding.summary ? (
          <p className="max-w-[72ch] whitespace-pre-line [overflow-wrap:anywhere]">
            <bdi>{finding.summary}</bdi>
          </p>
        ) : null}
      </header>
      <div className="grid gap-8 border-t border-rule pt-5 xl:grid-cols-2">
        <MeasuredColumn finding={finding} highlighted={highlighted} onCite={cite} />
        <ModelColumn finding={finding} highlighted={highlighted} onCite={cite} />
      </div>
      <div className="grid gap-8 border-t border-rule pt-5 xl:grid-cols-2">
        <EvidenceList index={evidence} highlighted={highlighted} />
        <ConfidenceBlock confidence={finding.confidence} />
      </div>
    </article>
  );
}
