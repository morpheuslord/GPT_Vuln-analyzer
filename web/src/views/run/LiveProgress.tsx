import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";

import { useAnnounce } from "@/app/announcer";
import { usePreferences } from "@/app/preferences";
import { Button } from "@/components/ui/button";
import { ACTIVITY_LIMIT, taskCounts, type ActivityEntry, type LiveTask, type RunProgress } from "@/domain/progress";
import { providerLabel } from "@/domain/providers";
import { cn } from "@/lib/cn";
import { Timestamp } from "@/lib/time";

/** Minimum gap between announcements from this panel, so a busy run does not flood a screen reader. */
const ANNOUNCE_GAP_MS = 2_000;
/** How close to the bottom (in px) still counts as "following" the log. */
const STICK_PX = 24;

const KIND_WORDS: Partial<Record<ActivityEntry["kind"], string>> = {
  warning: "Warning",
  error: "Error",
};

/** "tls, Claude" for a task or line tagged with a step and a provider; empty when neither. */
function where(stepId: string | null, provider: string | null): string {
  return [stepId, provider ? providerLabel(provider) : null].filter(Boolean).join(", ");
}

function percentWords(task: LiveTask): string {
  return task.percent === null ? "" : `${Math.round(task.percent)}%`;
}

/**
 * A bar for one task. With a known total it fills to the share done and reports its values;
 * without one it sweeps (or, when the reader asks for less motion, sits still and striped)
 * and says how much has been counted so far.
 */
function TaskBar({ task, labelId }: { task: LiveTask; labelId: string }) {
  const counts = taskCounts(task);
  const determinate = task.total !== null && task.percent !== null;
  return (
    <div
      role="progressbar"
      aria-labelledby={labelId}
      aria-valuemin={determinate ? 0 : undefined}
      aria-valuemax={determinate ? 100 : undefined}
      aria-valuenow={determinate ? Math.round(task.percent!) : undefined}
      aria-valuetext={determinate ? `${counts}, ${percentWords(task)}` : `${counts} so far`}
      data-testid={`bar-${task.task}`}
      data-determinate={determinate ? "true" : "false"}
      className="relative h-1.5 w-full overflow-hidden rounded-full bg-rule"
    >
      {determinate ? (
        <div
          className="h-full rounded-full bg-pencil transition-[width] duration-200 ease-out"
          style={{ width: `${Math.min(Math.max(task.percent!, 0), 100)}%` }}
        />
      ) : (
        <div
          className={cn(
            "h-full w-1/3 rounded-full bg-pencil motion-safe:animate-indeterminate",
            "motion-reduce:w-full motion-reduce:animate-none motion-reduce:bg-[repeating-linear-gradient(135deg,var(--pencil)_0_6px,transparent_6px_12px)] motion-reduce:opacity-60",
          )}
        />
      )}
    </div>
  );
}

function TaskRow({ task }: { task: LiveTask }) {
  const labelId = useId();
  const tag = where(task.stepId, task.provider);
  return (
    <li className="grid gap-1" data-testid="live-task">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4">
        <span className="min-w-0">
          <span id={labelId} className="font-medium text-ink">
            <bdi>{task.task}</bdi>
          </span>
          {tag ? (
            <span className="ml-2 text-sm text-graphite">
              <bdi>{tag}</bdi>
            </span>
          ) : null}
        </span>
        <span className="text-sm text-graphite tabular-nums">
          {taskCounts(task)}
          {task.percent !== null && task.total !== null ? ` · ${percentWords(task)}` : ""}
        </span>
      </div>
      <TaskBar task={task} labelId={labelId} />
      {task.item || task.message ? (
        <p className="truncate font-mono text-xs text-graphite" title={task.item ?? task.message}>
          <bdi>{task.item ?? task.message}</bdi>
        </p>
      ) : null}
    </li>
  );
}

function FinishedTask({ task }: { task: LiveTask }) {
  const tag = where(task.stepId, task.provider);
  return (
    <li className="text-sm">
      <bdi className="font-medium text-ink">{task.task}</bdi>
      {tag ? (
        <span className="text-graphite">
          {" "}
          (<bdi>{tag}</bdi>)
        </span>
      ) : null}
      <span className="text-graphite">: {taskCounts(task)}</span>
      {task.stopped ? <span className="font-medium text-sev-medium">, stopped early</span> : null}
    </li>
  );
}

function ActivityLine({ entry, verbose }: { entry: ActivityEntry; verbose: boolean }) {
  const label = KIND_WORDS[entry.kind];
  const tag = where(entry.stepId, entry.provider);
  const failed = entry.kind === "provider" && !entry.ok;
  return (
    <li className="grid grid-cols-[max-content_1fr] gap-x-3 py-0.5" data-kind={entry.kind}>
      {entry.ts ? (
        <time dateTime={entry.ts} className="font-mono text-xs leading-[var(--text-sm--line-height)] text-graphite">
          {Timestamp.clockTime(entry.ts)}
        </time>
      ) : (
        <span aria-hidden="true" />
      )}
      <span className="min-w-0 [overflow-wrap:anywhere]">
        {label ? (
          <span className={cn("font-medium", entry.kind === "error" ? "text-sev-critical" : "text-sev-medium")}>{label}: </span>
        ) : null}
        {failed ? <span className="font-medium text-sev-critical">Failed: </span> : null}
        {tag ? (
          <span className="text-graphite">
            <bdi>{tag}</bdi>:{" "}
          </span>
        ) : null}
        <bdi className="text-ink">{entry.text}</bdi>
        {verbose && entry.details.length ? (
          <span className="text-graphite">
            {" "}
            (<bdi>{entry.details.join(", ")}</bdi>)
          </span>
        ) : null}
      </span>
    </li>
  );
}

function Switch({ id, label, checked, onChange }: { id: string; label: string; checked: boolean; onChange: (on: boolean) => void }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <input
        id={id}
        type="checkbox"
        className="size-4 accent-[var(--pencil)]"
        checked={checked}
        onChange={(event) => onChange(event.target.checked)}
      />
      <label htmlFor={id} className="text-sm">
        {label}
      </label>
    </span>
  );
}

interface LiveProgressProps {
  progress: RunProgress;
  /** The run's own state says it is over, even if the stream never said so. */
  runFinished?: boolean;
}

/**
 * What a run is doing right now, below the stage matrix: one bar per task that is counting
 * (hosts, records, downloads, model batches), finished tasks folded into one line, and a
 * log of the tool's own steps, provider results, warnings and errors. Every string from the
 * server is drawn as text. Whether the log shows, and how much detail, are the reader's
 * choice and are remembered in this browser.
 */
export function LiveProgress({ progress, runFinished = false }: LiveProgressProps) {
  const { progressActivity, setProgressActivity, progressVerbose, setProgressVerbose } = usePreferences();
  const announce = useAnnounce();
  const ids = useId();
  const over = runFinished || progress.phase === "finished" || progress.phase === "failed";
  const tasks = progress.tasks();
  // Once the run is over nothing is counting any more, whatever the last event said.
  const active = over ? [] : tasks.filter((task) => !task.done);
  const finished = over
    ? tasks.map((task) => (task.done ? task : { ...task, done: true, stopped: true }))
    : tasks.filter((task) => task.done);
  const [showFinished, setShowFinished] = useState(false);

  const entries = progress.activity;
  const visible = progressVerbose ? entries : entries.filter((entry) => !entry.verbose);
  const hidden = entries.length - visible.length;

  // Announce finished tasks, warnings and errors that arrive while the page is open.
  const seen = useRef({ at: 0, seq: entries.at(-1)?.seq ?? 0 });
  useEffect(() => {
    const last = seen.current;
    const fresh = entries.filter((entry) => entry.seq > last.seq);
    if (!fresh.length) return;
    const errors = fresh.filter((entry) => entry.kind === "error" || (entry.kind === "provider" && !entry.ok));
    const warnings = fresh.filter((entry) => entry.kind === "warning");
    const tasksDone = fresh.filter((entry) => entry.kind === "task");
    const now = Date.now();
    if (errors.length) {
      // Errors always go out, at once.
      announce(errors.length === 1 ? `Error: ${errors[0]!.text}` : `${errors.length} new errors.`, "assertive");
      seen.current = { at: now, seq: fresh.at(-1)!.seq };
      return;
    }
    if (!warnings.length && !tasksDone.length) {
      seen.current = { ...last, seq: fresh.at(-1)!.seq };
      return;
    }
    if (now - last.at < ANNOUNCE_GAP_MS) return; // Kept: the next line to arrive after the gap says them.
    const parts = [
      warnings.length === 1 ? `Warning: ${warnings[0]!.text}.` : warnings.length ? `${warnings.length} new warnings.` : null,
      tasksDone.length === 1 ? `Finished ${tasksDone[0]!.text}.` : tasksDone.length ? `${tasksDone.length} tasks finished.` : null,
    ];
    announce(parts.filter(Boolean).join(" "));
    seen.current = { at: now, seq: fresh.at(-1)!.seq };
  }, [announce, entries]);

  // Follow the newest line, unless the reader scrolled up to read something.
  const log = useRef<HTMLDivElement>(null);
  const follow = useRef(true);
  const newest = visible.at(-1)?.seq ?? 0;
  useLayoutEffect(() => {
    const node = log.current;
    if (node && follow.current) node.scrollTop = node.scrollHeight;
  }, [newest, progressActivity]);

  if (over && tasks.length === 0 && entries.length === 0) return null;

  const finishedId = `${ids}-finished`;
  const logId = `${ids}-log`;
  const stopped = finished.filter((task) => task.stopped).length;
  const finishedSummary = [
    finished.length === 1 ? "1 task finished" : `${finished.length} tasks finished`,
    stopped ? `${stopped} stopped early` : null,
  ]
    .filter(Boolean)
    .join(", ");

  return (
    <section aria-labelledby={`${ids}-heading`} className="mt-6 grid max-w-3xl gap-3" data-testid="live-progress">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <h2 id={`${ids}-heading`} className="text-md font-semibold">
          Live progress
        </h2>
        <div className="flex flex-wrap gap-x-5 gap-y-1">
          <Switch id={`${ids}-show-log`} label="Show activity log" checked={progressActivity} onChange={setProgressActivity} />
          <Switch id={`${ids}-verbose`} label="Show every detail" checked={progressVerbose} onChange={setProgressVerbose} />
        </div>
      </div>

      {active.length ? (
        <ul aria-label="Tasks in progress" className="grid gap-3">
          {active.map((task) => (
            <TaskRow key={task.key} task={task} />
          ))}
        </ul>
      ) : !over ? (
        <p className="text-sm text-graphite">Nothing is counting right now.</p>
      ) : null}

      {finished.length ? (
        <div className="grid gap-1.5">
          <div className="flex flex-wrap items-center gap-3">
            <p className="text-sm text-graphite">{finishedSummary}.</p>
            <Button
              size="sm"
              variant="ghost"
              aria-expanded={showFinished}
              aria-controls={finishedId}
              onClick={() => setShowFinished((open) => !open)}
            >
              {showFinished ? "Hide finished tasks" : "Show finished tasks"}
            </Button>
          </div>
          <ul id={finishedId} hidden={!showFinished} aria-label="Finished tasks" className="grid gap-0.5 pl-1">
            {finished.map((task) => (
              <FinishedTask key={task.key} task={task} />
            ))}
          </ul>
        </div>
      ) : null}

      {progressActivity ? (
        <div className="grid gap-1">
          <h3 id={`${logId}-heading`} className="text-sm font-medium text-graphite">
            Activity
          </h3>
          {visible.length ? (
            <div
              ref={log}
              id={logId}
              role="log"
              aria-labelledby={`${logId}-heading`}
              // The announcer speaks the lines that matter; reading every line would drown it out.
              aria-live="off"
              // A scrolling box must take focus so keyboard users can scroll it (WCAG 2.1.1).
              // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
              tabIndex={0}
              onScroll={(event) => {
                const node = event.currentTarget;
                follow.current = node.scrollHeight - node.scrollTop - node.clientHeight < STICK_PX;
              }}
              className="max-h-64 overflow-y-auto rounded-[var(--radius-panel)] border border-rule bg-sheet px-3 py-2 text-sm"
            >
              <ol>
                {visible.map((entry) => (
                  <ActivityLine key={entry.seq} entry={entry} verbose={progressVerbose} />
                ))}
              </ol>
            </div>
          ) : (
            <p className="text-sm text-graphite">{over ? "Nothing was logged." : "Nothing logged yet."}</p>
          )}
          {progress.activityDropped || hidden ? (
            <p className="text-xs text-graphite">
              {progress.activityDropped ? `Showing the newest ${ACTIVITY_LIMIT} lines. ` : ""}
              {hidden
                ? `${hidden === 1 ? "1 routine line is" : `${hidden} routine lines are`} hidden; turn on "Show every detail" to see ${hidden === 1 ? "it" : "them"}.`
                : ""}
            </p>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
