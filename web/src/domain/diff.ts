import type { DiffFilter, Finding } from "@/api/contract";

import { LedgerView } from "./ledger";

export interface DiffGroup {
  key: DiffFilter;
  label: string;
  findings: Finding[];
}

const LABELS: Record<DiffFilter, string> = {
  new: "New",
  resolved: "Resolved",
  unchanged: "Unchanged",
};

/** A run compared with the previous run of the same name, as the server computed it. */
export class RunDiff {
  constructor(private readonly groupsByKey: Readonly<Record<DiffFilter, readonly Finding[]>>) {}

  /** New first (what needs attention), then resolved, then unchanged; each in ledger order. */
  groups(): DiffGroup[] {
    return (["new", "resolved", "unchanged"] as const).map((key) => ({
      key,
      label: LABELS[key],
      findings: new LedgerView(this.groupsByKey[key] ?? []).sorted(),
    }));
  }

  total(): number {
    return this.groups().reduce((sum, group) => sum + group.findings.length, 0);
  }

  /** True when nothing is new or resolved. */
  isQuiet(): boolean {
    return (this.groupsByKey.new?.length ?? 0) === 0 && (this.groupsByKey.resolved?.length ?? 0) === 0;
  }
}
