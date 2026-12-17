import { useEffect, useRef, useState } from "react";

import { useAnnounce } from "@/app/announcer";
import { Button } from "@/components/ui/button";
import { PIPELINE_ROW, STAGE_NAMES, STAGES, type CellState, type RunProgress } from "@/domain/progress";
import { providerLabel } from "@/domain/providers";
import { cn } from "@/lib/cn";

const CELL_WORDS: Record<CellState, string> = {
  na: "does not apply",
  idle: "not started",
  running: "running",
  done: "done",
  failed: "failed",
  skipped: "skipped",
};

/** Minimum gap between stage announcements, so a fast run does not flood a screen reader. */
const ANNOUNCE_GAP_MS = 2_000;

function rowName(row: string): string {
  return row === PIPELINE_ROW ? "Pipeline" : providerLabel(row);
}

/** One cell's mark. Shape carries the state; colour only repeats it. */
function CellMark({ state, model }: { state: CellState; model: boolean }) {
  const colour = state === "failed" ? "var(--sev-critical)" : model ? "var(--pencil)" : "var(--ink)";
  return (
    <svg
      width="14"
      height="14"
      viewBox="0 0 14 14"
      aria-hidden="true"
      data-state={state}
      className={cn(
        "transition-[opacity,transform] duration-[180ms] ease-out",
        state === "idle" ? "scale-90 opacity-70" : "scale-100 opacity-100",
      )}
    >
      {state === "done" ? <rect x="1.5" y="1.5" width="11" height="11" rx="1.5" fill={colour} /> : null}
      {state === "running" ? (
        <>
          <rect x="1.5" y="1.5" width="11" height="11" rx="1.5" fill="none" stroke={colour} strokeWidth="1.25" />
          <rect x="1.5" y="1.5" width="5.5" height="11" rx="1.5" fill={colour} />
        </>
      ) : null}
      {state === "failed" ? <path d="M3 3 L11 11 M11 3 L3 11" stroke={colour} strokeWidth="2" strokeLinecap="round" /> : null}
      {state === "skipped" ? <path d="M3.5 7 H10.5" stroke={colour} strokeWidth="1.5" strokeLinecap="round" /> : null}
      {state === "idle" ? (
        <rect x="2" y="2" width="10" height="10" rx="1.5" fill="none" stroke="var(--edge)" strokeWidth="1" />
      ) : null}
    </svg>
  );
}

interface ProgressMatrixProps {
  progress: RunProgress;
  /** The run's own state says it is over, even if the stream never said so. */
  runFinished?: boolean;
}

/**
 * Stages (columns) by provider (rows), filled in as events arrive. Every cell has words
 * for screen readers; a polite live region reports progress at most every two seconds and
 * always reports the end. Once the run is over the matrix folds into one line.
 */
export function ProgressMatrix({ progress, runFinished = false }: ProgressMatrixProps) {
  const announce = useAnnounce();
  const over = progress.phase === "finished" || progress.phase === "failed" || runFinished;
  const [expanded, setExpanded] = useState(false);
  const lastAnnounced = useRef({ at: 0, done: 0, phase: progress.phase });
  const cells = progress.cells();
  const applicable = cells.flat().filter((cell) => cell.state !== "na");
  const done = applicable.filter((cell) => cell.state === "done").length;

  useEffect(() => {
    const last = lastAnnounced.current;
    if (progress.phase !== last.phase && (progress.phase === "finished" || progress.phase === "failed")) {
      announce(progress.phase === "failed" ? "The run failed." : "The run finished.", progress.phase === "failed" ? "assertive" : "polite");
      lastAnnounced.current = { at: Date.now(), done, phase: progress.phase };
      return;
    }
    const now = Date.now();
    if (done > last.done && now - last.at >= ANNOUNCE_GAP_MS) {
      announce(`${done} of ${applicable.length} stages done.`);
      lastAnnounced.current = { at: now, done, phase: progress.phase };
    } else if (progress.phase !== last.phase) {
      lastAnnounced.current = { ...last, phase: progress.phase };
    }
  }, [announce, applicable.length, done, progress.phase]);

  const summary = [
    progress.phase === "failed" ? "Failed" : over ? "Finished" : progress.phase === "pending" ? "Waiting for the first event" : "Running",
    progress.exitCode !== null ? `exit code ${progress.exitCode}` : null,
    `${progress.findingsSeen === 1 ? "1 finding" : `${progress.findingsSeen} findings`} reported`,
    progress.errors.length ? `${progress.errors.length === 1 ? "1 error" : `${progress.errors.length} errors`}` : null,
    progress.stepsStarted > 1 ? `${progress.stepsStarted} steps` : null,
  ]
    .filter(Boolean)
    .join(", ");

  const showTable = !over || expanded;
  return (
    <section aria-label="Progress" className="grid gap-3">
      {over ? (
        <div className="flex flex-wrap items-center gap-3">
          <p className="text-graphite">{summary}.</p>
          <Button size="sm" variant="ghost" aria-expanded={expanded} aria-controls="progress-matrix" onClick={() => setExpanded((open) => !open)}>
            {expanded ? "Hide progress" : "Show progress"}
          </Button>
        </div>
      ) : (
        <p className="text-graphite">
          {summary}
          {progress.currentStep ? (
            <>
              . Current step <bdi className="font-mono text-sm text-ink">{progress.currentStep}</bdi>
            </>
          ) : null}
          .
        </p>
      )}
      <div id="progress-matrix" hidden={!showTable} className="overflow-x-auto">
        <table className="border-collapse text-sm">
          <caption className="sr-only">Progress by stage and provider</caption>
          <thead>
            <tr>
              <td className="w-32" />
              {STAGES.map((stage) => (
                <th key={stage} scope="col" className="w-10 px-1.5 pb-1.5 text-center font-medium text-graphite">
                  <abbr title={STAGE_NAMES[stage]} className="no-underline">
                    {stage}
                  </abbr>
                  <span className="sr-only">, {STAGE_NAMES[stage]}</span>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {cells.map((row) => {
              const name = row[0]?.row ?? "";
              const model = name !== PIPELINE_ROW;
              return (
                <tr key={name} className="border-t border-rule">
                  <th scope="row" className={cn("py-1.5 pr-4 text-left font-medium", model ? "text-pencil" : "text-ink")}>
                    <bdi>{rowName(name)}</bdi>
                  </th>
                  {row.map((cell) => (
                    <td key={cell.stage} className="px-1.5 py-1.5 text-center" data-testid={`cell-${cell.row}-${cell.stage}`}>
                      <span className="inline-flex justify-center">
                        {cell.state === "na" ? null : <CellMark state={cell.state} model={model} />}
                      </span>
                      <span className="sr-only">{CELL_WORDS[cell.state]}</span>
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {progress.errors.length || progress.warnings.length ? (
        <ul className="grid gap-1 text-sm">
          {progress.errors.map((text, index) => (
            <li key={`e${index}`} className="text-ink">
              <span className="font-medium text-sev-critical">Error: </span>
              <bdi>{text}</bdi>
            </li>
          ))}
          {progress.warnings.map((text, index) => (
            <li key={`w${index}`} className="text-graphite">
              <span className="font-medium text-sev-medium">Warning: </span>
              <bdi>{text}</bdi>
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}
