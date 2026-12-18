import type { ReportCoverage } from "@/api/contract";

/** The words a dry run gets everywhere: CLI, reports, TUI and here. */
export const DRY_RUN_TEXT = "Dry run: nothing was stored";

/**
 * Wording for "What was analysed", kept in step with the CLI (`gva.report.coverage`): one line
 * per report, and an empty run reads "No findings in <tool> on <subject>: <summary>".
 */
export class CoverageText {
  constructor(private readonly report: ReportCoverage) {}

  /** `tool on subject`, or the tool alone when it had no subject. */
  where(): string {
    return this.report.subject ? `${this.report.tool} on ${this.report.subject}` : this.report.tool;
  }

  /** The tool's summary, or why nothing was analysed. */
  summary(): string {
    const { summary, empty_reason: reason } = this.report.coverage;
    if (summary) return summary;
    if (reason) return `nothing was analysed: ${reason}`;
    return this.where();
  }

  noFindings(): string {
    return `No findings in ${this.where()}: ${this.summary()}`;
  }

  /** A reason worth its own line: the summary is there and does not already say it. */
  extraReason(): string | null {
    const { summary, empty_reason: reason } = this.report.coverage;
    return summary && reason ? reason : null;
  }

  isDryRun(): boolean {
    return this.report.coverage.stored === false;
  }
}
