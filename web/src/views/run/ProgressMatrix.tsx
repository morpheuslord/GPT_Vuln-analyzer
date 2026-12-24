import { useEffect, useId, useRef, useState, type SVGProps } from "react";

import { useAnnounce } from "@/app/announcer";
import { Ident } from "@/components/Ident";
import { SideMark } from "@/components/SideMark";
import { Button } from "@/components/ui/button";
import { PIPELINE_ROW, STAGE_NAMES, STAGES, type CellState, type RunProgress } from "@/domain/progress";
import { providerLabel } from "@/domain/providers";
import { gsap, motionAllowed, useGSAP } from "@/lib/motion";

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

/** The outline of a mark: a square for the pipeline's own stages, a circle for a model's. */
function Outline({ model, ...paint }: { model: boolean } & SVGProps<SVGRectElement & SVGCircleElement>) {
  return model ? <circle cx="8" cy="8" r="5.5" {...paint} /> : <rect x="2.5" y="2.5" width="11" height="11" rx="2" {...paint} />;
}

/** The left half of the same shape: work that has started and is not over. */
const LEFT_HALF = {
  square: "M8 2.5H4.5a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2H8z",
  round: "M8 2.5a5.5 5.5 0 0 0 0 11z",
};

/**
 * One cell's mark. Shape carries the state and the side; colour only repeats the state. The mark
 * pops when its stage moves on while the page is open, never when it is first drawn.
 */
function CellMark({ state, model, still }: { state: CellState; model: boolean; still: boolean }) {
  const mark = useRef<SVGSVGElement>(null);
  const drawn = useRef(state);

  useGSAP(
    () => {
      const changed = drawn.current !== state;
      drawn.current = state;
      if (!motionAllowed()) return;
      if (!changed || still || state === "idle") return;
      gsap.from(mark.current, { scale: 0.5, duration: 0.35, ease: "back.out(2.5)", clearProps: "transform" });
    },
    { dependencies: [state], revertOnUpdate: true },
  );

  return (
    <svg ref={mark} width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" focusable="false" data-state={state} data-shape={model ? "round" : "square"}>
      {state === "done" ? <Outline model={model} fill="var(--ink)" stroke="var(--ink)" /> : null}
      {state === "running" ? (
        <>
          <Outline model={model} fill="none" stroke="var(--st-running)" strokeWidth="1.6" />
          <path d={model ? LEFT_HALF.round : LEFT_HALF.square} fill="var(--st-running)" />
        </>
      ) : null}
      {state === "failed" ? <path d="M4 4l8 8M12 4l-8 8" stroke="var(--st-fail)" strokeWidth="2" strokeLinecap="round" /> : null}
      {state === "skipped" ? <path d="M4.5 8h7" stroke="var(--graphite)" strokeWidth="1.5" strokeLinecap="round" /> : null}
      {state === "idle" ? <Outline model={model} fill="none" stroke="var(--edge)" /> : null}
    </svg>
  );
}

interface ProgressMatrixProps {
  progress: RunProgress;
  /** The run's own state says it is over, even if the stream never said so. */
  runFinished?: boolean;
  /** The run's own state says it failed, so the summary never calls it finished. */
  runFailed?: boolean;
}

/**
 * Stages (columns) by provider (rows), filled in as events arrive. Every cell has words
 * for screen readers; a polite live region reports progress at most every two seconds and
 * always reports the end. Once the run is over the matrix folds into one line. It is the first
 * thing in the frame that `LiveProgress` draws.
 */
export function ProgressMatrix({ progress, runFinished = false, runFailed = false }: ProgressMatrixProps) {
  const announce = useAnnounce();
  const ids = useId();
  const over = progress.phase === "finished" || progress.phase === "failed" || runFinished || runFailed;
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
    runFailed || progress.phase === "failed" ? "Failed" : over ? "Finished" : progress.phase === "pending" ? "Waiting for the first event" : "Running",
    progress.exitCode !== null ? `exit code ${progress.exitCode}` : null,
    `${progress.findingsSeen === 1 ? "1 finding" : `${progress.findingsSeen} findings`} reported`,
    progress.errors.length ? `${progress.errors.length === 1 ? "1 error" : `${progress.errors.length} errors`}` : null,
    progress.stepsStarted > 1 ? `${progress.stepsStarted} steps` : null,
  ]
    .filter(Boolean)
    .join(", ");

  const showTable = !over || expanded;
  return (
    <section aria-labelledby={`${ids}-heading`} className="grid min-w-0 gap-3.5">
      <h2 id={`${ids}-heading`} className="text-lg font-medium">
        Progress
      </h2>
      {over ? (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <p className="text-graphite">{summary}.</p>
          <Button size="sm" aria-expanded={expanded} aria-controls={`${ids}-matrix`} onClick={() => setExpanded((open) => !open)}>
            {expanded ? "Hide progress" : "Show progress"}
          </Button>
        </div>
      ) : (
        <p className="text-graphite">
          {summary}
          {progress.currentStep ? (
            <>
              . Current step <Ident className="text-ink">{progress.currentStep}</Ident>
            </>
          ) : null}
          .
        </p>
      )}
      <div id={`${ids}-matrix`} hidden={!showTable} className="overflow-x-auto">
        <table className="w-full table-fixed border-collapse text-sm">
          <caption className="sr-only">Progress by stage and provider</caption>
          <thead>
            <tr>
              <td className="w-32" />
              {STAGES.map((stage) => (
                <th key={stage} scope="col" className="pb-1 text-center font-normal text-graphite">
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
                  <th scope="row" className="py-2 pr-3 text-left font-medium">
                    <span className="flex items-center gap-1.5">
                      <SideMark side={model ? "model" : "measured"} />
                      <bdi className="line-clamp-2 min-w-0 [overflow-wrap:anywhere]">{rowName(name)}</bdi>
                    </span>
                  </th>
                  {row.map((cell) => (
                    <td key={cell.stage} className="py-2 text-center" data-testid={`cell-${cell.row}-${cell.stage}`}>
                      <span className="inline-flex align-middle">
                        {cell.state === "na" ? null : <CellMark state={cell.state} model={model} still={over} />}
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
        <ul className="grid gap-1 text-sm [overflow-wrap:anywhere]">
          {progress.errors.map((text, index) => (
            <li key={`e${index}`} className="text-ink">
              <span className="font-medium text-st-fail">Error: </span>
              <bdi>{text}</bdi>
            </li>
          ))}
          {progress.warnings.map((text, index) => (
            <li key={`w${index}`} className="text-graphite">
              <span className="font-medium text-st-warn">Warning: </span>
              <bdi>{text}</bdi>
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}
