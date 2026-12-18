import type { ReportCoverage } from "@/api/contract";
import { CoverageText, DRY_RUN_TEXT } from "@/domain/coverage";

interface CoveragePanelProps {
  coverage: readonly ReportCoverage[];
  /** The run found nothing, so each report opens with "No findings in ...". */
  noFindings: boolean;
}

/**
 * What each tool of a finished run analysed: its summary, the counts behind it, a few redacted
 * sample lines and whether a dry run kept anything. Every value is target-influenced text, so
 * it is rendered as text inside `<bdi>` and never as markup.
 */
export function CoveragePanel({ coverage, noFindings }: CoveragePanelProps) {
  if (coverage.length === 0) return null;
  return (
    <section aria-labelledby="coverage-heading" className="mt-6 max-w-[88ch]">
      <h2 id="coverage-heading" className="text-lg font-medium text-ink">
        What was analysed
      </h2>
      <ul className="mt-2 grid gap-4">
        {coverage.map((report, index) => {
          const text = new CoverageText(report);
          const items = report.coverage.items ?? [];
          const sample = report.coverage.sample ?? [];
          const reason = text.extraReason();
          return (
            <li key={`${report.tool}-${index}`} className="border-l-2 border-rule py-1 pl-4" data-testid="coverage-report">
              <h3 className="flex flex-wrap items-baseline gap-x-3 font-medium text-ink">
                <bdi>{text.where()}</bdi>
                {text.isDryRun() ? (
                  <span className="rounded-sm border border-sev-medium px-1.5 text-xs font-medium text-sev-medium">{DRY_RUN_TEXT}</span>
                ) : null}
              </h3>
              <p className="mt-1">
                <bdi>{noFindings ? text.noFindings() : text.summary()}</bdi>
              </p>
              {reason ? (
                <p className="mt-1 text-sm text-graphite">
                  Nothing was analysed: <bdi>{reason}</bdi>
                </p>
              ) : null}
              {items.length ? (
                <dl className="mt-2 grid grid-cols-[max-content_1fr] gap-x-6 gap-y-0.5 text-sm">
                  {items.map((item, at) => (
                    <div key={`${item.label}-${at}`} className="contents">
                      <dt className="text-graphite">
                        <bdi>{item.label}</bdi>
                      </dt>
                      <dd className="break-words">
                        <bdi>{item.value}</bdi>
                      </dd>
                    </div>
                  ))}
                </dl>
              ) : null}
              {sample.length ? (
                <figure className="mt-2">
                  <figcaption className="text-sm text-graphite">Sample lines (secrets masked)</figcaption>
                  <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-all border border-rule bg-sheet p-2 font-mono text-xs">
                    {sample.join("\n")}
                  </pre>
                </figure>
              ) : null}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
