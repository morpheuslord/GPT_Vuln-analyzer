import { CONTRACT_GAPS } from "@/api/gaps";
import { useHealth } from "@/api/queries";
import type { ThemeChoice } from "@/app/ThemeController";
import { usePreferences } from "@/app/preferences";
import { ErrorNote, Note } from "@/components/Notice";
import { PageHeader } from "@/components/PageHeader";
import { Field } from "@/components/ui/field";
import { NativeSelect } from "@/components/ui/input";
import { KNOWN_PROVIDERS, providerLabel } from "@/domain/providers";

import { TokenForm } from "./TokenForm";

const THEMES: { value: ThemeChoice; label: string }[] = [
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
  { value: "system", label: "Match system" },
];

function ServerSection() {
  const health = useHealth();
  const data = health.data;
  const limited = Boolean(data?.auth_required && !data.providers_usable);
  const usable = new Set(data?.providers_usable ?? []);
  return (
    <section aria-labelledby="server-heading" className="grid max-w-2xl gap-3">
      <h2 id="server-heading" className="text-lg font-semibold">
        Server
      </h2>
      {health.error ? <ErrorNote error={health.error} /> : null}
      {health.isPending ? <p className="text-graphite">Asking the server.</p> : null}
      {data ? (
        <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1">
          <dt className="text-graphite">Version</dt>
          <dd>
            <bdi>{data.version}</bdi>
          </dd>
          <dt className="text-graphite">Status</dt>
          <dd>{data.status === "ok" ? "Working" : data.status === "degraded" ? "Working with problems" : "Unknown"}</dd>
          <dt className="text-graphite">Needs a token</dt>
          <dd>{data.auth_required ? "Yes" : "No"}</dd>
        </dl>
      ) : null}
      {data?.problems?.length ? (
        <div>
          <h3 className="font-medium">Problems</h3>
          <ul className="mt-1 grid list-disc gap-1 pl-5">
            {data.problems.map((line) => (
              <li key={line}>
                <bdi>{line}</bdi>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {data ? (
        limited ? (
          <Note title="Provider details need the token.">Save the token below to see which providers this server can use.</Note>
        ) : (
          <table className="w-full max-w-md border-collapse text-left">
            <caption className="pb-2 text-left font-medium">Model providers</caption>
            <thead className="text-sm text-graphite">
              <tr className="border-b border-rule">
                <th scope="col" className="py-1.5 pr-4 font-normal">
                  Provider
                </th>
                <th scope="col" className="py-1.5 font-normal">
                  On this server
                </th>
              </tr>
            </thead>
            <tbody>
              {KNOWN_PROVIDERS.map((key) => (
                <tr key={key} className="border-b border-rule">
                  <th scope="row" className="py-1.5 pr-4 font-normal">
                    {providerLabel(key)}
                  </th>
                  <td className="py-1.5">{usable.has(key) ? "Usable" : "Not usable on this server"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )
      ) : null}
      <Note>{CONTRACT_GAPS.providerDetails}</Note>
    </section>
  );
}

function PreferenceSwitch({
  id,
  label,
  hint,
  checked,
  onChange,
}: {
  id: string;
  label: string;
  hint: string;
  checked: boolean;
  onChange: (on: boolean) => void;
}) {
  return (
    <div className="flex items-start gap-2">
      <input
        id={id}
        type="checkbox"
        className="mt-1 size-4 accent-[var(--pencil)]"
        checked={checked}
        onChange={(event) => onChange(event.target.checked)}
        aria-describedby={`${id}-hint`}
      />
      <div>
        <label htmlFor={id} className="font-medium">
          {label}
        </label>
        <p id={`${id}-hint`} className="text-sm text-graphite">
          {hint}
        </p>
      </div>
    </div>
  );
}

function PreferencesSection() {
  const { theme, setTheme, singleKeys, setSingleKeys, progressActivity, setProgressActivity, progressVerbose, setProgressVerbose } =
    usePreferences();
  return (
    <section aria-labelledby="prefs-heading" className="grid max-w-xl gap-4">
      <h2 id="prefs-heading" className="text-lg font-semibold">
        This browser
      </h2>
      <Field id="settings-theme" label="Theme">
        {(control) => (
          <NativeSelect {...control} value={theme} onChange={(event) => setTheme(event.target.value as ThemeChoice)}>
            {THEMES.map((item) => (
              <option key={item.value} value={item.value}>
                {item.label}
              </option>
            ))}
          </NativeSelect>
        )}
      </Field>
      <div className="flex items-start gap-2">
        <input
          id="settings-single-keys"
          type="checkbox"
          className="mt-1 size-4 accent-[var(--pencil)]"
          checked={singleKeys}
          onChange={(event) => setSingleKeys(event.target.checked)}
          aria-describedby="settings-single-keys-hint"
        />
        <div>
          <label htmlFor="settings-single-keys" className="font-medium">
            Single-key shortcuts
          </label>
          <p id="settings-single-keys-hint" className="text-sm text-graphite">
            Keys like j, k and / act without a modifier. Turn this off if they clash with your screen reader or speech
            input. Ctrl+K (Cmd+K on a Mac) and Escape always work.
          </p>
        </div>
      </div>
      <fieldset className="grid gap-3">
        <legend className="mb-1 font-medium">Live progress on a run</legend>
        <PreferenceSwitch
          id="settings-progress-activity"
          label="Show the activity log"
          hint="A timed log of what the run is doing: each tool step, provider results, warnings and errors."
          checked={progressActivity}
          onChange={setProgressActivity}
        />
        <PreferenceSwitch
          id="settings-progress-verbose"
          label="Show every detail"
          hint="Adds routine lines to the log (each pipeline stage, each finished task) and the details each event carries."
          checked={progressVerbose}
          onChange={setProgressVerbose}
        />
      </fieldset>
    </section>
  );
}

/** The API token, what the server can do, and this browser's preferences. */
export function SettingsView() {
  return (
    <>
      <PageHeader title="Settings" lede="The API token for this tab, what the server can do, and how this page looks." />
      <div className="grid gap-10">
        <TokenForm />
        <ServerSection />
        <PreferencesSection />
      </div>
    </>
  );
}
