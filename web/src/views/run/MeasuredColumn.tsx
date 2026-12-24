import type { ReactNode } from "react";

import type { Finding } from "@/api/contract";
import { Ident } from "@/components/Ident";
import { SeverityTag } from "@/components/SeverityTag";

import { FactChip } from "./EvidenceList";
import { MeasuredSide } from "./TwoSides";

interface ColumnProps {
  finding: Finding;
  highlighted: string | null;
  onCite: (id: string) => void;
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-px">
      <dt className="text-sm text-graphite">{label}</dt>
      <dd className="min-w-0 [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}

/**
 * The deterministic side: what a rule measured, from `det_finding`. The weakness and CVEs show
 * here only where they differ from the finding's own, which its title block already lists.
 */
export function MeasuredColumn({ finding, highlighted, onCite }: ColumnProps) {
  const det = finding.det_finding;
  const listed = new Set([finding.cwe, ...(finding.cves ?? [])]);
  const weaknesses = [det?.cwe, ...(det?.cves ?? [])].filter((id): id is string => Boolean(id) && !listed.has(id!));
  return (
    <MeasuredSide headingId="measured-heading">
      {det ? (
        <dl className="grid gap-2.5">
          <Row label="Rule">
            <Ident>{det.rule_id}</Ident>
            <span className="ml-2 text-sm text-graphite">
              <bdi>{det.rule_source}</bdi> <bdi>{det.rule_version}</bdi>
            </span>
          </Row>
          <Row label="Severity">
            <SeverityTag value={det.severity} />
          </Row>
          <Row label="Finding">
            <bdi className="font-medium">{det.title}</bdi>
          </Row>
          {det.description ? (
            <Row label="Description">
              <bdi className="whitespace-pre-line">{det.description}</bdi>
            </Row>
          ) : null}
          {det.remediation ? (
            <Row label="Remediation">
              <bdi className="whitespace-pre-line">{det.remediation}</bdi>
            </Row>
          ) : null}
          {det.attribution ? (
            <Row label="Credit">
              <bdi>{det.attribution}</bdi>
            </Row>
          ) : null}
          {weaknesses.length ? (
            <Row label="Weakness and CVEs">
              <span className="flex flex-wrap gap-x-3 gap-y-1">
                {weaknesses.map((id) => (
                  <Ident key={id}>{id}</Ident>
                ))}
              </span>
            </Row>
          ) : null}
          <Row label="Cites">
            {det.fact_refs.length ? (
              <span className="flex flex-wrap gap-1.5">
                {det.fact_refs.map((id) => (
                  <FactChip key={id} id={id} highlighted={highlighted === id} onActivate={onCite} />
                ))}
              </span>
            ) : (
              <span className="text-graphite">No facts</span>
            )}
          </Row>
        </dl>
      ) : (
        <p className="text-graphite">No deterministic rule raised this.</p>
      )}
    </MeasuredSide>
  );
}
