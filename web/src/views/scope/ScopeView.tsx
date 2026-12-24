import { CheckCircleIcon, XCircleIcon } from "@phosphor-icons/react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";

import { useAnnounce } from "@/app/announcer";
import { CONTRACT_GAPS } from "@/api/gaps";
import { CodeArea } from "@/components/CodeArea";
import { Ident } from "@/components/Ident";
import { Note } from "@/components/Notice";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { cn } from "@/lib/cn";

import { EXAMPLE_SCOPE } from "./scopeSchema";
import { ScopeDraft, type ScopeIssue, type ScopeParse, type ScopeSummary } from "./ScopeDraft";

const CHECK_DELAY_MS = 200;
const EDITOR_ID = "scope-editor";
const NO_ISSUES: readonly ScopeIssue[] = [];

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

/** The summary in sentences, so it reads the same to eyes and to a screen reader. */
function sentences(summary: ScopeSummary): string[] {
  const allowed = [
    plural(summary.allowCidrs, "address range", "address ranges"),
    plural(summary.allowDomains, "domain", "domains"),
    plural(summary.allowUrls, "URL prefix", "URL prefixes"),
  ];
  return [
    `Allows ${allowed.join(", ")}.`,
    summary.denyEntries ? `Denies ${plural(summary.denyEntries, "entry", "entries")}; deny rules win.` : "Denies nothing.",
    summary.allowIntrusive ? "Intrusive probes are allowed." : "Intrusive probes are not allowed.",
    summary.allowStateChangingApi ? "State-changing API calls are allowed." : "State-changing API calls are not allowed.",
    summary.nonProduction ? "Marked as a non-production target." : "Treated as production.",
  ];
}

/** The frame of a check result: an icon, words and a colour that say the same. */
function CheckPanel({ id, ok, title, children }: { id: string; ok: boolean; title: string; children: ReactNode }) {
  const StateIcon = ok ? CheckCircleIcon : XCircleIcon;
  return (
    <div id={id} className={cn("grid gap-2 rounded-[var(--radius-panel)] border bg-sheet px-4.5 py-4", ok ? "border-rule" : "border-st-fail")}>
      <h2 className={cn("flex items-center gap-1.5 font-medium", ok ? "text-st-ok" : "text-st-fail")}>
        <StateIcon size={18} weight="bold" aria-hidden="true" className="shrink-0" />
        {title}
      </h2>
      {children}
    </div>
  );
}

/** One problem in the draft, with a way to its line. */
function Issue({ issue, onJump }: { issue: ScopeIssue; onJump: (line: number) => void }) {
  const { line, path, message } = issue;
  return (
    <li className="grid gap-0.5 border-t border-rule pt-2 first:border-0 first:pt-0">
      <div className="flex flex-wrap items-baseline gap-x-2">
        {line ? (
          <Button variant="link" size="inline" className="min-h-6" onClick={() => onJump(line)}>
            Line {line}
          </Button>
        ) : (
          <span className="font-medium">Whole file</span>
        )}
        {path ? <Ident clamp={2} className="min-w-0 text-graphite">{path}</Ident> : null}
      </div>
      <p className="text-sm [overflow-wrap:anywhere]">
        <bdi>{message}</bdi>
      </p>
    </li>
  );
}

/**
 * Write the scope file that tool runs carry: what GVA may touch. It is checked against
 * the same schema the server uses as you type, every problem points at a line, and the
 * draft stays in this browser until you launch.
 */
export function ScopeView() {
  const [text, setText] = useState(() => ScopeDraft.load().text);
  const [checked, setChecked] = useState<{ parse: ScopeParse; summary: ScopeSummary | null } | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const editor = useRef<HTMLTextAreaElement>(null);
  const announce = useAnnounce();

  useEffect(() => {
    const timer = window.setTimeout(() => {
      const draft = new ScopeDraft(text);
      setChecked(text.trim() ? { parse: draft.parse(), summary: draft.summary() } : null);
    }, CHECK_DELAY_MS);
    return () => window.clearTimeout(timer);
  }, [text]);

  const errors = checked && !checked.parse.ok ? checked.parse.errors : NO_ISSUES;
  const badLines = useMemo(() => new Set(errors.flatMap((issue) => issue.line ?? [])), [errors]);

  const save = () => {
    try {
      new ScopeDraft(text).save();
      setSaved("Draft saved in this browser.");
      announce("Draft saved.");
    } catch {
      setSaved("This browser would not store the draft. It is still used until you close the tab.");
    }
  };

  const jumpTo = (line: number) => {
    const area = editor.current;
    if (!area) return;
    const offset = new ScopeDraft(text).offsetOfLine(line);
    // The caret goes first: focus then scrolls it into view.
    area.setSelectionRange(offset, offset);
    area.focus();
  };

  const checkId = errors.length ? "scope-errors" : checked?.parse.ok ? "scope-summary" : null;

  return (
    <>
      <PageHeader
        title="Scope"
        lede="What GVA may touch. Tool runs send this scope with them; the server checks it again."
        actions={
          <>
            <Button
              onClick={() => {
                setText(EXAMPLE_SCOPE);
                setSaved(null);
              }}
            >
              Load example
            </Button>
            <Button variant="primary" onClick={save}>
              Save draft
            </Button>
          </>
        }
      />
      <div className="@container">
        <div className="grid items-start gap-x-10 gap-y-6 @2xl:grid-cols-[minmax(0,1fr)_17.5rem]">
          <div className="grid gap-1.5">
            <Field id={EDITOR_ID} label="Scope file (YAML)" hint={CONTRACT_GAPS.scopeStore}>
              {(control) => (
                <CodeArea
                  {...control}
                  ref={editor}
                  value={text}
                  rows={18}
                  badLines={badLines}
                  aria-describedby={[checkId, control["aria-describedby"]].filter(Boolean).join(" ")}
                  aria-invalid={errors.length ? true : undefined}
                  onChange={(event) => {
                    setText(event.target.value);
                    setSaved(null);
                  }}
                />
              )}
            </Field>
            <p role="status" className="text-sm empty:hidden">
              {saved ?? ""}
            </p>
          </div>

          <aside aria-label="Scope check" className="grid gap-4 @2xl:pt-6.5">
            {!text.trim() ? <Note title="No scope yet.">Write one, or load the example to start from it.</Note> : null}
            {errors.length ? (
              <CheckPanel id="scope-errors" ok={false} title={`${plural(errors.length, "problem", "problems")} to fix`}>
                <ul className="grid min-w-0 gap-2">
                  {errors.map((issue, index) => (
                    <Issue key={`${issue.line ?? "x"}-${issue.path}-${index}`} issue={issue} onJump={jumpTo} />
                  ))}
                </ul>
              </CheckPanel>
            ) : null}
            {checked?.parse.ok && checked.summary ? (
              <CheckPanel id="scope-summary" ok title="Looks valid">
                <ul className="grid gap-1 text-graphite">
                  {sentences(checked.summary).map((line) => (
                    <li key={line}>{line}</li>
                  ))}
                </ul>
              </CheckPanel>
            ) : null}
          </aside>
        </div>
      </div>
    </>
  );
}
