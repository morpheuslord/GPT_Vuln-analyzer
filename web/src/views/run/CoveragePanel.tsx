import type { ReportCoverage } from "@/api/contract";
import { TitleBlock } from "@/components/TitleBlock";
import { Badge } from "@/components/ui/badge";
import { CoverageText, DRY_RUN_TEXT } from "@/domain/coverage";
import { cn } from "@/lib/cn";

interface CoveragePanelProps {
  coverage: readonly ReportCoverage[];
  /** The run found nothing, so each report opens with "No findings in ...". */
  noFindings: boolean;
}

/** One tool's report: what it read, the counts behind that, and a few redacted lines, in one frame. */
function Report({ report, noFindings }: { report: ReportCoverage; noFindings: boolean }) {
  const text = new CoverageText(report);
  const items = report.coverage.items ?? [];
  const sample = report.coverage.sample ?? [];
  const reason = text.extraReason();
  return (
    <li className="overflow-hidden rounded-[var(--radius-panel)] border border-ink" data-testid="coverage-report">
      <div className="grid gap-2 px-4.5 py-3.5">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <h3 className="min-w-0 text-md font-medium [overflow-wrap:anywhere]">
            <bdi>{text.where()}</bdi>
          </h3>
          {text.isDryRun() ? <Badge tone="warn">{DRY_RUN_TEXT}</Badge> : null}
        </div>
        <p className="max-w-[88ch] [overflow-wrap:anywhere]">
          <bdi>{noFindings ? text.noFindings() : text.summary()}</bdi>
        </p>
        {reason ? (
          <p className="max-w-[88ch] text-sm text-graphite [overflow-wrap:anywhere]">
            Nothing was analysed: <bdi>{reason}</bdi>
          </p>
        ) : null}
      </div>
      {items.length ? (
        <TitleBlock
          nested
          // The server's labels start in lower case; the last line of the frame is not drawn twice.
          className={cn("[&_dt]:first-letter:uppercase", !sample.length && "border-b-0")}
          cells={items.map((item) => ({ label: item.label, value: <bdi>{item.value}</bdi> }))}
        />
      ) : null}
      {sample.length ? (
        <figure className={cn("bg-sheet px-4.5 py-3", !items.length && "border-t border-rule")}>
          <figcaption className="text-sm text-graphite">Sample lines (secrets masked)</figcaption>
          <pre className="mt-1 font-mono text-[0.8125rem] leading-5 [overflow-wrap:anywhere] whitespace-pre-wrap">{sample.join("\n")}</pre>
        </figure>
      ) : null}
    </li>
  );
}

/**
 * What each tool of a finished run analysed: its summary, the counts behind it, a few redacted
 * sample lines and whether a dry run kept anything. Every value is target-influenced text, so
 * it is rendered as text inside `<bdi>` and never as markup.
 */
export function CoveragePanel({ coverage, noFindings }: CoveragePanelProps) {
  if (coverage.length === 0) return null;
  return (
    <section aria-labelledby="coverage-heading" className="grid gap-3">
      <h2 id="coverage-heading" className="text-lg font-medium">
        What was analysed
      </h2>
      <ul className="grid gap-4">
        {coverage.map((report, index) => (
          <Report key={`${report.tool}-${index}`} report={report} noFindings={noFindings} />
        ))}
      </ul>
    </section>
  );
}
