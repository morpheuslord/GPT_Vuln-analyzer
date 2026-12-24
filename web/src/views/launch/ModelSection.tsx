import type { LLMMode } from "@/api/contract";
import { Note } from "@/components/Notice";
import { Choice } from "@/components/ui/choice";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { KNOWN_PROVIDERS, providerLabel } from "@/domain/providers";

import { ChoiceGroup, Section, type PartProps } from "./FormParts";

const LLM_MODES: { value: LLMMode; label: string; hint: string }[] = [
  {
    value: "blind-reveal",
    label: "Blind, then reveal",
    hint: "Each model reads the evidence first, then sees the measured result. Disagreements show.",
  },
  { value: "seeded", label: "Seeded", hint: "Models see the measured result from the start. Cheaper, less independent." },
  { value: "off", label: "Off", hint: "Measured results only. No model is called." },
];

interface ModelSectionProps extends PartProps {
  /** The server said that none of its providers can be used, so there is no mode to pick. */
  noProviders: boolean;
}

/** Whether models read the evidence, which ones, and the one-time code some cloud sources ask for. */
export function ModelSection({ form, update, errors, noProviders }: ModelSectionProps) {
  const { llmMode, providers, mfa } = form.values;
  return (
    <Section title="Model analysis">
      {(heading) => (
        <>
          {noProviders ? (
            <Note title="Off">No provider is usable on this server, so the run uses measured results only.</Note>
          ) : (
            <ChoiceGroup labelledBy={heading} className="grid gap-2.5">
              {LLM_MODES.map((mode) => (
                <Choice
                  key={mode.value}
                  kind="radio"
                  tile
                  id={`launch-llm-${mode.value}`}
                  name="llm"
                  label={mode.label}
                  hint={mode.hint}
                  checked={llmMode === mode.value}
                  onChange={() => update({ llmMode: mode.value })}
                />
              ))}
            </ChoiceGroup>
          )}

          <ChoiceGroup
            id="launch-providers"
            legend="Providers"
            error={errors.get("providers")}
            errorId="launch-providers-error"
            className="flex flex-wrap gap-x-6 gap-y-2.5"
          >
            {KNOWN_PROVIDERS.map((name) => {
              const usable = form.usableProviders.includes(name);
              const others = providers.filter((item) => item !== name);
              return (
                <Choice
                  key={name}
                  kind="check"
                  id={`launch-provider-${name}`}
                  label={providerLabel(name)}
                  hint={usable ? undefined : "Not usable on this server"}
                  disabled={!usable || llmMode === "off"}
                  checked={usable && providers.includes(name)}
                  onChange={(event) => update({ providers: event.target.checked ? [...others, name] : others })}
                />
              );
            })}
          </ChoiceGroup>

          <Field
            id="launch-mfa"
            label="MFA code"
            aside="optional"
            hint="Only for cloud sources that ask for one. Sent once with this run and not kept."
            error={errors.get("mfa") ?? null}
            className="max-w-64"
          >
            {(control) => (
              <Input
                {...control}
                type="password"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={8}
                className="font-mono"
                value={mfa}
                onChange={(event) => update({ mfa: event.target.value.trim() })}
              />
            )}
          </Field>
        </>
      )}
    </Section>
  );
}
