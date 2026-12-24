import { useLayoutEffect, useMemo, useRef, useState } from "react";

import type { Finding } from "@/api/contract";
import { Ident } from "@/components/Ident";
import { Seal } from "@/components/Seal";
import { SeverityTag } from "@/components/SeverityTag";
import { TitleBlock, type TitleBlockCell } from "@/components/TitleBlock";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ReconciliationInfo } from "@/domain/reconciliation";
import { gsap, motionAllowed, useGSAP } from "@/lib/motion";

import { ConfidenceBlock } from "./ConfidenceBlock";
import { EvidenceIndex, EvidenceList } from "./EvidenceList";
import { MeasuredColumn } from "./MeasuredColumn";
import { ModelColumn } from "./ModelColumn";
import { TwoSides } from "./TwoSides";

const VERIFICATION_WORDS: Record<string, string> = {
  VERIFIED: "Verified by a deterministic re-check",
  REFUTED: "Refuted by a deterministic re-check",
  UNVERIFIABLE: "Could not be re-checked",
  NOT_CHECKED: "Not re-checked",
};

/** What identifies the finding. A weakness or CVEs get a cell only when the server names one. */
function facts(finding: Finding): TitleBlockCell[] {
  const cells: TitleBlockCell[] = [{ label: "Subject", value: <Ident>{finding.subject}</Ident> }];
  if (finding.cwe) cells.push({ label: "Weakness", value: <Ident>{finding.cwe}</Ident> });
  if (finding.cves?.length) {
    cells.push({
      label: "CVEs",
      value: finding.cves.map((cve) => (
        <Ident key={cve} className="mr-3 inline-block last:mr-0">
          {cve}
        </Ident>
      )),
    });
  }
  cells.push({ label: "Fingerprint", value: <Ident>{finding.fingerprint}</Ident> });
  return cells;
}

interface FindingDetailProps {
  finding: Finding;
  /** Shown above the heading where there is no room for both and the detail replaces the list. */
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
  const root = useRef<HTMLElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const back = useRef<HTMLButtonElement>(null);

  // The way back only shows when the detail took the list's place, and the focused row went with
  // it. Then the heading takes focus; beside the list, focus stays on the row so j and k go on.
  useLayoutEffect(() => {
    if (document.activeElement === document.body) return;
    if (back.current?.checkVisibility?.()) heading.current?.focus();
  }, []);

  useGSAP(
    () => {
      if (!motionAllowed()) return;
      gsap.from(root.current, { x: -18, duration: 0.36, clearProps: "transform" });
      gsap.from("[data-side=measured]", { x: -26, duration: 0.5, delay: 0.05, clearProps: "transform" });
      gsap.from("[data-side=model]", { x: 26, duration: 0.5, delay: 0.05, clearProps: "transform" });
    },
    { scope: root },
  );

  const cite = (id: string) => {
    setHighlighted(id);
    document.getElementById(EvidenceIndex.anchor(id))?.focus();
  };

  return (
    <article ref={root} aria-labelledby="finding-heading" className="grid min-w-0 gap-5.5" data-testid="finding-detail">
      {onBack ? (
        <Button ref={back} variant="link" size="inline" onClick={onBack} className="min-h-6 justify-self-start @min-[56rem]/split:hidden">
          Back to the list
        </Button>
      ) : null}
      <header className="grid gap-2.5">
        <h2
          ref={heading}
          id="finding-heading"
          tabIndex={-1}
          className="text-xl font-medium [overflow-wrap:anywhere] focus-visible:outline-none"
        >
          <bdi>{finding.title}</bdi>
        </h2>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
          <Seal state={finding.state} withLabel />
          <SeverityTag value={finding.severity} />
          <span className="min-w-0 [overflow-wrap:anywhere] text-graphite">
            <bdi>{finding.tool}</bdi>
          </span>
          <span className="text-graphite">{VERIFICATION_WORDS[finding.verification] ?? "Re-check status unknown"}</span>
          {finding.needs_review ? <Badge tone="warn">Needs review</Badge> : null}
        </div>
        <p className="text-sm text-graphite">{info.description}</p>
        {finding.summary ? (
          <p className="max-w-[72ch] whitespace-pre-line [overflow-wrap:anywhere]">
            <bdi>{finding.summary}</bdi>
          </p>
        ) : null}
      </header>
      <TitleBlock cells={facts(finding)} />
      <TwoSides className="rounded-[var(--radius-panel)] border border-ink">
        <MeasuredColumn finding={finding} highlighted={highlighted} onCite={cite} />
        <ModelColumn finding={finding} highlighted={highlighted} onCite={cite} />
      </TwoSides>
      <ConfidenceBlock confidence={finding.confidence} />
      <EvidenceList index={evidence} highlighted={highlighted} />
    </article>
  );
}
