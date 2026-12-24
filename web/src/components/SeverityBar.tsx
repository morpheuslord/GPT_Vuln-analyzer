import { useMemo } from "react";

import type { Finding } from "@/api/contract";
import { SeverityScale } from "@/domain/severity";

import { DimensionBar } from "./DimensionBar";

interface SeverityBarProps {
  findings: readonly Pick<Finding, "severity">[];
  /** Singular and plural of what is counted. */
  noun?: readonly [string, string];
  selected?: string | null;
  onSelect?: (severity: string | null) => void;
  className?: string;
}

/** How the findings spread over the severities, most severe first. Press a part to filter by it. */
export function SeverityBar({ findings, noun = ["finding", "findings"], selected, onSelect, className }: SeverityBarProps) {
  const segments = useMemo(
    () =>
      [...SeverityScale.LEVELS].reverse().map((level) => ({
        key: level.key,
        label: level.label,
        count: findings.filter((finding) => SeverityScale.of(finding.severity).key === level.key).length,
        fill: `var(--fill-${level.key})`,
      })),
    [findings],
  );
  const word = findings.length === 1 ? noun[0] : noun[1];
  return (
    <DimensionBar
      label={`${noun[1].charAt(0).toUpperCase()}${noun[1].slice(1)} by severity`}
      total={`${findings.length} ${word}`}
      segments={segments}
      selected={selected}
      onSelect={onSelect}
      className={className}
    />
  );
}
