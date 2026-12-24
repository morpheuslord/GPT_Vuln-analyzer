import { CheckCircleIcon, WarningIcon } from "@phosphor-icons/react";

import { CONTRACT_GAPS } from "@/api/gaps";
import { useHealth } from "@/api/queries";
import type { ThemeChoice } from "@/app/ThemeController";
import { usePreferences, type Density, type MotionChoice } from "@/app/preferences";
import { ErrorNote, Note } from "@/components/Notice";
import { PageHeader } from "@/components/PageHeader";
import { Skeleton } from "@/components/Skeleton";
import { TitleBlock } from "@/components/TitleBlock";
import { Choice } from "@/components/ui/choice";
import { Field } from "@/components/ui/field";
import { NativeSelect } from "@/components/ui/input";
import { KNOWN_PROVIDERS, providerLabel } from "@/domain/providers";

import { SettingsSection } from "./SettingsSection";
import { TokenForm } from "./TokenForm";

const THEMES: readonly Option<ThemeChoice>[] = [
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
  { value: "system", label: "Match system" },
];
const DENSITIES: readonly Option<Density>[] = [
  { value: "comfortable", label: "Comfortable" },
  { value: "compact", label: "Compact" },
];
const MOTIONS: readonly Option<MotionChoice>[] = [
  { value: "system", label: "Match system" },
  { value: "off", label: "Off" },
];
const SIDEBARS: readonly Option<"open" | "folded">[] = [
  { value: "open", label: "Names and icons" },
  { value: "folded", label: "Icons only" },
];

interface Option<T extends string> {
  value: T;
  label: string;
}

interface PreferenceSelectProps<T extends string> {
  id: string;
  label: string;
  hint: string;
  options: readonly Option<T>[];
  value: T;
  onChange: (value: T) => void;
}

/** One choice out of a few words, remembered in this browser as soon as it changes. */
function PreferenceSelect<T extends string>({ id, label, hint, options, value, onChange }: PreferenceSelectProps<T>) {
  return (
    <Field id={id} label={label} hint={hint}>
      {(control) => (
        <NativeSelect {...control} value={value} onChange={(event) => onChange(event.target.value as T)}>
          {options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </NativeSelect>
      )}
    </Field>
  );
}

function ServerStatus({ status }: { status: string }) {
  if (status === "ok") {
    return (
      <span className="inline-flex items-center gap-1.5 text-st-ok">
        <CheckCircleIcon size={18} weight="bold" aria-hidden="true" />
        <span>Working</span>
      </span>
    );
  }
  if (status === "degraded") {
    return (
      <span className="inline-flex items-center gap-1.5 text-st-warn">
        <WarningIcon size={18} weight="bold" aria-hidden="true" className="shrink-0" />
        <span>Working with problems</span>
      </span>
    );
  }
  return <span>Unknown</span>;
}

function ProviderTable({ usable }: { usable: ReadonlySet<string> }) {
  return (
    <table className="w-full border-collapse text-left">
      <caption className="pb-1 text-left text-md font-medium">Model providers</caption>
      <thead className="text-sm text-graphite">
        <tr className="border-b border-ink">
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
            <th scope="row" className="py-2 pr-4 font-normal">
              {providerLabel(key)}
            </th>
            <td className="py-2">
              {usable.has(key) ? (
                <span className="inline-flex items-center gap-1.5 font-medium text-st-ok">
                  <CheckCircleIcon size={18} weight="bold" aria-hidden="true" />
                  <span>Usable</span>
                </span>
              ) : (
                <span className="text-graphite">Not usable on this server</span>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function ServerSection() {
  const health = useHealth();
  const data = health.data;
  const limited = Boolean(data?.auth_required && !data.providers_usable);
  return (
    <SettingsSection id="server-heading" title="Server" note="What this server reports about itself.">
      {health.error ? <ErrorNote error={health.error} /> : null}
      {health.isPending ? (
        <>
          <p className="text-graphite">Asking the server.</p>
          <Skeleton className="h-16 rounded-[var(--radius-panel)]" />
        </>
      ) : null}
      {data ? (
        <TitleBlock
          cells={[
            { label: "Version", value: <bdi>{data.version}</bdi> },
            { label: "Status", value: <ServerStatus status={data.status} /> },
            { label: "Needs a token", value: data.auth_required ? "Yes" : "No" },
          ]}
        />
      ) : null}
      {data?.problems?.length ? (
        <Note tone="warn" title={<h3>Problems</h3>}>
          <ul className="grid gap-1">
            {data.problems.map((line) => (
              <li key={line}>
                <bdi>{line}</bdi>
              </li>
            ))}
          </ul>
        </Note>
      ) : null}
      {data ? (
        limited ? (
          <Note title="Provider details need the token.">Save the token above to see which providers this server can use.</Note>
        ) : (
          <ProviderTable usable={new Set(data.providers_usable ?? [])} />
        )
      ) : null}
      <p className="text-sm text-graphite">{CONTRACT_GAPS.providerDetails}</p>
    </SettingsSection>
  );
}

function AppearanceSection() {
  const { theme, setTheme, density, setDensity, motion, setMotion, sidebarOpen, setSidebarOpen } = usePreferences();
  return (
    <SettingsSection id="appearance-heading" title="Appearance" note="Remembered in this browser.">
      <div className="grid gap-x-3 gap-y-4 sm:grid-cols-2">
        <PreferenceSelect
          id="settings-theme"
          label="Theme"
          hint="Black on white, or white on black."
          options={THEMES}
          value={theme}
          onChange={setTheme}
        />
        <PreferenceSelect
          id="settings-density"
          label="Row height"
          hint="Compact fits more findings on screen."
          options={DENSITIES}
          value={density}
          onChange={setDensity}
        />
        <PreferenceSelect
          id="settings-motion"
          label="Motion"
          hint="Off stops every animation."
          options={MOTIONS}
          value={motion}
          onChange={setMotion}
        />
        <PreferenceSelect
          id="settings-sidebar"
          label="Sidebar"
          hint="Icons only leaves more room for the page."
          options={SIDEBARS}
          value={sidebarOpen ? "open" : "folded"}
          onChange={(value) => setSidebarOpen(value === "open")}
        />
      </div>
    </SettingsSection>
  );
}

function KeyboardSection() {
  const { singleKeys, setSingleKeys } = usePreferences();
  return (
    <SettingsSection id="keyboard-heading" title="Keyboard" note="Remembered in this browser. Press ? for the full list.">
      <Choice
        kind="switch"
        id="settings-single-keys"
        label="Single-key shortcuts"
        hint="Keys like j, k and / act without a modifier. Turn this off if they clash with your screen reader or speech input. Ctrl+K (Cmd+K on a Mac) and Escape always work."
        checked={singleKeys}
        onChange={(event) => setSingleKeys(event.target.checked)}
      />
    </SettingsSection>
  );
}

function ProgressSection() {
  const { progressActivity, setProgressActivity, progressVerbose, setProgressVerbose } = usePreferences();
  return (
    <SettingsSection id="progress-heading" title="Live progress on a run" note="Remembered in this browser.">
      <Choice
        kind="switch"
        id="settings-progress-activity"
        label="Show the activity log"
        hint="A timed log of what the run is doing: each tool step, provider results, warnings and errors."
        checked={progressActivity}
        onChange={(event) => setProgressActivity(event.target.checked)}
      />
      <Choice
        kind="switch"
        id="settings-progress-verbose"
        label="Show every detail"
        hint="Adds routine lines to the log (each pipeline stage, each finished task) and the details each event carries."
        checked={progressVerbose}
        onChange={(event) => setProgressVerbose(event.target.checked)}
      />
    </SettingsSection>
  );
}

/** The API token, what the server can do, and this browser's preferences. */
export function SettingsView() {
  return (
    <>
      <PageHeader title="Settings" lede="The API token for this tab, what the server can do, and how this page looks." />
      <div className="@container">
        <TokenForm />
        <ServerSection />
        <AppearanceSection />
        <KeyboardSection />
        <ProgressSection />
      </div>
    </>
  );
}
