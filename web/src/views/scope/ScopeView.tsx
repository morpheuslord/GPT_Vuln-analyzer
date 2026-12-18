import { useEffect, useMemo, useRef, useState } from "react";

import { useAnnounce } from "@/app/announcer";
import { CONTRACT_GAPS } from "@/api/gaps";
import { Note } from "@/components/Notice";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/ui/button";

import { EXAMPLE_SCOPE } from "./scopeSchema";
import { ScopeDraft, type ScopeParse, type ScopeSummary } from "./ScopeDraft";

const CHECK_DELAY_MS = 200;
const EDITOR_ID = "scope-editor";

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
  const gutter = useRef<HTMLDivElement>(null);
  const announce = useAnnounce();

  useEffect(() => {
    const timer = window.setTimeout(() => {
      const draft = new ScopeDraft(text);
      setChecked(text.trim() ? { parse: draft.parse(), summary: draft.summary() } : null);
    }, CHECK_DELAY_MS);
    return () => window.clearTimeout(timer);
  }, [text]);

  const lines = useMemo(() => Math.max(1, text.split("\n").length), [text]);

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
    area.focus();
    area.setSelectionRange(offset, offset);
  };

  const errors = checked && !checked.parse.ok ? checked.parse.errors : [];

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
      <Note className="mb-4">{CONTRACT_GAPS.scopeStore}</Note>

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_22rem]">
        <div className="grid gap-1.5">
          <label htmlFor={EDITOR_ID} className="text-sm font-medium">
            Scope file (YAML)
          </label>
          <div className="flex overflow-hidden rounded-[var(--radius-control)] border border-edge bg-sheet focus-within:outline-2 focus-within:outline-pencil">
            <div
              ref={gutter}
              aria-hidden="true"
              className="pointer-events-none overflow-hidden border-r border-rule px-2 py-2 text-right font-mono text-[0.8125rem] leading-6 text-graphite select-none"
            >
              {Array.from({ length: lines }, (_, index) => (
                <div key={index + 1}>{index + 1}</div>
              ))}
            </div>
            <textarea
              ref={editor}
              id={EDITOR_ID}
              value={text}
              spellCheck={false}
              autoCapitalize="off"
              autoComplete="off"
              wrap="off"
              rows={24}
              aria-describedby={errors.length ? "scope-errors" : checked?.parse.ok ? "scope-summary" : undefined}
              aria-invalid={errors.length ? true : undefined}
              onScroll={(event) => {
                if (gutter.current) gutter.current.scrollTop = event.currentTarget.scrollTop;
              }}
              onChange={(event) => {
                setText(event.target.value);
                setSaved(null);
              }}
              className="min-h-[24rem] w-full resize-y bg-transparent px-3 py-2 font-mono text-[0.8125rem] leading-6 outline-none"
            />
          </div>
          <p role="status" className="text-sm text-graphite empty:hidden">
            {saved ?? ""}
          </p>
        </div>

        <aside aria-label="Scope check" className="grid content-start gap-4">
          {!text.trim() ? (
            <Note title="No scope yet.">Write one, or load the example to start from it.</Note>
          ) : null}
          {errors.length ? (
            <div id="scope-errors">
              <h2 className="font-semibold text-sev-critical">
                {plural(errors.length, "problem", "problems")} to fix
              </h2>
              <ul className="mt-2 grid gap-2">
                {errors.map((issue, index) => (
                  <li key={`${issue.line ?? "x"}-${issue.path}-${index}`}>
                    {issue.line ? (
                      <Button variant="link" size="inline" className="whitespace-normal text-left" onClick={() => jumpTo(issue.line ?? 1)}>
                        Line {issue.line}
                      </Button>
                    ) : (
                      <span className="font-medium">Whole file</span>
                    )}
                    {issue.path ? <span className="ml-1.5 font-mono text-sm text-graphite">{issue.path}</span> : null}
                    <p className="text-sm">
                      <bdi>{issue.message}</bdi>
                    </p>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          {checked?.parse.ok && checked.summary ? (
            <div id="scope-summary">
              <h2 className="font-semibold">Looks valid</h2>
              <ul className="mt-2 grid gap-1 text-graphite">
                {sentences(checked.summary).map((line) => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
            </div>
          ) : null}
        </aside>
      </div>
    </>
  );
}
