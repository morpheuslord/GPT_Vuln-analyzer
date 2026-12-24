import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";

import { useAnnounce } from "@/app/announcer";
import { usePreferences } from "@/app/preferences";
import { Button } from "@/components/ui/button";
import { Choice } from "@/components/ui/choice";
import { ACTIVITY_LIMIT, taskCounts, type ActivityEntry, type LiveTask, type RunProgress } from "@/domain/progress";
import { providerLabel } from "@/domain/providers";
import { cn } from "@/lib/cn";
import { gsap, motionAllowed, useGSAP } from "@/lib/motion";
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

/** Stripes over the whole track, for a bar that would sweep if the reader had not asked for less motion. */
const STILL_BAR = cn(
  "motion-reduce:w-full motion-reduce:animate-none motion-reduce:bg-transparent motion-reduce:bg-[repeating-linear-gradient(135deg,var(--ink)_0_6px,transparent_6px_12px)]",
  "[[data-motion=off]_&]:w-full [[data-motion=off]_&]:bg-transparent [[data-motion=off]_&]:bg-[repeating-linear-gradient(135deg,var(--ink)_0_6px,transparent_6px_12px)]",
);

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
      className="relative h-2 w-full overflow-hidden rounded-[2px] bg-wash"
    >
      {determinate ? (
        <div
          className="h-full origin-left bg-ink transition-transform duration-200 ease-out"
          style={{ transform: `scaleX(${Math.min(Math.max(task.percent!, 0), 100) / 100})` }}
        />
      ) : (
        <div className={cn("h-full w-1/3 rounded-[2px] bg-ink motion-safe:animate-indeterminate", STILL_BAR)} />
      )}
    </div>
  );
}

function TaskRow({ task }: { task: LiveTask }) {
  const labelId = useId();
  const tag = where(task.stepId, task.provider);
  return (
    <li className="grid min-w-0 gap-1.5" data-testid="live-task">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 text-sm">
        <span className="min-w-0 [overflow-wrap:anywhere]">
          <span id={labelId} className="font-medium text-ink">
            <bdi>{task.task}</bdi>
          </span>
          {tag ? (
            <span className="ml-1.5 text-graphite">
              <bdi>{tag}</bdi>
            </span>
          ) : null}
        </span>
        <span className="text-graphite">
          {taskCounts(task)}
          {task.percent !== null && task.total !== null ? `, ${percentWords(task)}` : ""}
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
    <li className="[overflow-wrap:anywhere]">
      <bdi className="font-medium text-ink">{task.task}</bdi>
      {tag ? (
        <span className="text-graphite">
          {" "}
          (<bdi>{tag}</bdi>)
        </span>
      ) : null}
      <span className="text-graphite">: {taskCounts(task)}</span>
      {task.stopped ? <span className="font-medium text-st-warn">, stopped early</span> : null}
    </li>
  );
}

function ActivityLine({ entry, verbose }: { entry: ActivityEntry; verbose: boolean }) {
  const label = KIND_WORDS[entry.kind];
  const tag = where(entry.stepId, entry.provider);
  const failed = entry.kind === "provider" && !entry.ok;
  return (
    <li className="grid grid-cols-[max-content_1fr] gap-x-3.5 py-0.5" data-kind={entry.kind} data-seq={entry.seq}>
      {entry.ts ? (
        <time dateTime={entry.ts} className="font-mono text-xs leading-[var(--text-sm--line-height)] text-graphite">
          {Timestamp.clockTime(entry.ts)}
        </time>
      ) : (
        <span aria-hidden="true" />
      )}
      <span className="min-w-0 [overflow-wrap:anywhere]">
        {label ? (
          <span className={cn("font-medium", entry.kind === "error" ? "text-st-fail" : "text-st-warn")}>{label}: </span>
        ) : null}
        {failed ? <span className="font-medium text-st-fail">Failed: </span> : null}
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

/** Finished tasks folded into one line that opens. */
function FinishedTasks({ tasks }: { tasks: readonly LiveTask[] }) {
  const [open, setOpen] = useState(false);
  const listId = useId();
  const stopped = tasks.filter((task) => task.stopped).length;
  const summary = [
    tasks.length === 1 ? "1 task finished" : `${tasks.length} tasks finished`,
    stopped ? `${stopped} stopped early` : null,
  ]
    .filter(Boolean)
    .join(", ");
  return (
    <div className="grid gap-2">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <p className="text-graphite">{summary}.</p>
        <Button size="sm" aria-expanded={open} aria-controls={listId} onClick={() => setOpen((shown) => !shown)}>
          {open ? "Hide finished tasks" : "Show finished tasks"}
        </Button>
      </div>
      <ul id={listId} hidden={!open} aria-label="Finished tasks" className="grid gap-0.5 text-sm">
        {tasks.map((task) => (
          <FinishedTask key={task.key} task={task} />
        ))}
      </ul>
    </div>
  );
}

/**
 * The tool's own steps, provider results, warnings and errors, newest last. Whether the log
 * shows, and how much detail, are the reader's choice and are remembered in this browser.
 */
function ActivityLog({ progress, over }: { progress: RunProgress; over: boolean }) {
  const { progressActivity, setProgressActivity, progressVerbose, setProgressVerbose } = usePreferences();
  const headingId = useId();
  const entries = progress.activity;
  const visible = progressVerbose ? entries : entries.filter((entry) => !entry.verbose);
  const hidden = entries.length - visible.length;

  // Follow the newest line, unless the reader scrolled up to read something.
  const log = useRef<HTMLDivElement>(null);
  const follow = useRef(true);
  const newest = visible.at(-1)?.seq ?? 0;
  useLayoutEffect(() => {
    const node = log.current;
    if (node && follow.current) node.scrollTop = node.scrollHeight;
  }, [newest, progressActivity]);

  // A line that has just arrived rises into place; what was there when the page opened stays put.
  const latest = entries.at(-1)?.seq ?? 0;
  const risen = useRef(latest);
  useGSAP(
    () => {
      const last = risen.current;
      risen.current = latest;
      if (!motionAllowed()) return;
      if (over || latest <= last || !log.current) return;
      const fresh = [...log.current.querySelectorAll<HTMLElement>("[data-seq]")].filter((line) => Number(line.dataset.seq) > last);
      if (fresh.length) gsap.from(fresh, { y: 14, opacity: 0, duration: 0.3, clearProps: "transform,opacity" });
    },
    { dependencies: [latest] },
  );

  return (
    <div className="grid min-w-0 content-start gap-3 border-t border-rule bg-sheet px-4.5 pt-4 pb-4.5 @2xl:border-t-0 @2xl:border-l">
      <div className="flex flex-wrap items-center justify-between gap-x-5 gap-y-2">
        <h3 id={headingId} className="text-md font-medium">
          Activity
        </h3>
        <div className="flex flex-wrap gap-x-5 gap-y-2 text-sm">
          <Choice kind="switch" className="leading-6" label="Show activity log" checked={progressActivity} onChange={(event) => setProgressActivity(event.target.checked)} />
          <Choice kind="switch" className="leading-6" label="Show every detail" checked={progressVerbose} onChange={(event) => setProgressVerbose(event.target.checked)} />
        </div>
      </div>
      {!progressActivity ? null : visible.length ? (
        <div
          ref={log}
          role="log"
          aria-labelledby={headingId}
          // The announcer speaks the lines that matter; reading every line would drown it out.
          aria-live="off"
          // A scrolling box must take focus so keyboard users can scroll it (WCAG 2.1.1).
          // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
          tabIndex={0}
          onScroll={(event) => {
            const node = event.currentTarget;
            follow.current = node.scrollHeight - node.scrollTop - node.clientHeight < STICK_PX;
          }}
          // Shorter once the run is over, so the findings start higher on the page.
          className={cn("overflow-y-auto text-sm", over ? "max-h-36" : "max-h-64")}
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
      {progressActivity && (progress.activityDropped || hidden) ? (
        <p className="text-xs text-graphite">
          {progress.activityDropped ? `Showing the newest ${ACTIVITY_LIMIT} lines. ` : ""}
          {hidden
            ? `${hidden === 1 ? "1 routine line is" : `${hidden} routine lines are`} hidden; turn on "Show every detail" to see ${hidden === 1 ? "it" : "them"}.`
            : ""}
        </p>
      ) : null}
    </div>
  );
}

interface LiveProgressProps {
  progress: RunProgress;
  /** The run's own state says it is over, even if the stream never said so. */
  runFinished?: boolean;
  /** The stage matrix, drawn at the top of the Progress half. It stays mounted when the run ends. */
  children?: ReactNode;
}

/**
 * What a run is doing right now, in one frame: on the left the stage matrix and one bar per task
 * that is counting (hosts, records, downloads, model batches), with finished tasks folded into one
 * line; on the right the activity log. Every string from the server is drawn as text.
 */
export function LiveProgress({ progress, runFinished = false, children }: LiveProgressProps) {
  const announce = useAnnounce();
  const over = runFinished || progress.phase === "finished" || progress.phase === "failed";
  const tasks = progress.tasks();
  // Once the run is over nothing is counting any more, whatever the last event said.
  const active = over ? [] : tasks.filter((task) => !task.done);
  const finished = over
    ? tasks.map((task) => (task.done ? task : { ...task, done: true, stopped: true }))
    : tasks.filter((task) => task.done);
  const entries = progress.activity;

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

  const silent = over && tasks.length === 0 && entries.length === 0;
  if (silent && !children) return null;

  return (
    <section
      aria-label="Live progress"
      className="@container overflow-hidden rounded-[var(--radius-panel)] border border-rule"
      data-testid="live-progress"
    >
      <div className={cn("grid grid-cols-1", !silent && "@2xl:grid-cols-2")}>
        <div className="grid min-w-0 grid-cols-1 content-start gap-3.5 px-4.5 pt-4 pb-4.5">
          {children}
          {active.length ? (
            <ul aria-label="Tasks in progress" className="grid grid-cols-1 gap-3.5">
              {active.map((task) => (
                <TaskRow key={task.key} task={task} />
              ))}
            </ul>
          ) : !over ? (
            <p className="text-sm text-graphite">Nothing is counting right now.</p>
          ) : null}
          {finished.length ? <FinishedTasks tasks={finished} /> : null}
        </div>
        {silent ? null : <ActivityLog progress={progress} over={over} />}
      </div>
    </section>
  );
}
