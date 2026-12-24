import { Choice } from "@/components/ui/choice";
import { linkClass } from "@/components/ui/link";
import { cn } from "@/lib/cn";
import type { ScopeParse } from "@/views/scope/ScopeDraft";

import { ChoiceGroup, FieldError, Section, type PartProps } from "./FormParts";

/** The tile's label covers its whole face, so the link is lifted above it to stay a link. */
function ScopeLink() {
  return (
    <a className={cn(linkClass, "relative")} href="#/scope">
      Scope
    </a>
  );
}

function DraftHint({ draft }: { draft: ScopeParse | null }) {
  if (!draft) {
    return (
      <>
        No draft yet. Write one on the <ScopeLink /> page.
      </>
    );
  }
  if (draft.ok) return "The draft from the Scope page is sent with this run and checked again by the server.";
  return (
    <>
      The draft has {draft.errors.length === 1 ? "one problem" : `${draft.errors.length} problems`}. Fix it on the <ScopeLink /> page.
    </>
  );
}

interface ScopeSectionProps extends PartProps {
  /** The checked draft from the Scope page, or null when there is none. */
  draft: ScopeParse | null;
}

/** What a tool run may touch, and the consent an intrusive tool needs. */
export function ScopeSection({ form, update, errors, draft }: ScopeSectionProps) {
  const { scopeChoice, allowIntrusive } = form.values;
  const consentError = errors.get("intrusive");
  return (
    <Section title="Scope">
      {(heading) => (
        <>
          <ChoiceGroup labelledBy={heading} error={errors.get("scope")} errorId="launch-scope-error">
            <Choice
              kind="radio"
              tile
              id="launch-scope-none"
              name="scope"
              label="Single target, no scope file"
              hint="The server builds a one-target scope from the target above."
              checked={scopeChoice === "none"}
              onChange={() => update({ scopeChoice: "none" })}
            />
            <Choice
              kind="radio"
              tile
              id="launch-scope-draft"
              name="scope"
              label="Use my scope draft"
              hint={<DraftHint draft={draft} />}
              checked={scopeChoice === "draft"}
              onChange={() => update({ scopeChoice: "draft" })}
            />
          </ChoiceGroup>

          {form.requiresIntrusiveConsent() ? (
            <div className="grid gap-1.5">
              <Choice
                kind="check"
                id="launch-intrusive"
                label={<span className="font-medium">Allow intrusive probes</span>}
                hint="Sends intrusive probes. Needs allow_intrusive in the scope file too."
                checked={allowIntrusive}
                onChange={(event) => update({ allowIntrusive: event.target.checked })}
                aria-invalid={consentError ? true : undefined}
                aria-describedby={consentError ? "launch-intrusive-error launch-intrusive-hint" : "launch-intrusive-hint"}
              />
              {consentError ? <FieldError id="launch-intrusive-error">{consentError}</FieldError> : null}
            </div>
          ) : null}
        </>
      )}
    </Section>
  );
}
