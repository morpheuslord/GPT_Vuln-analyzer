import { MonitorIcon, MoonIcon, SunIcon } from "@phosphor-icons/react";

import { cn } from "@/lib/cn";

import { usePreferences } from "./preferences";

const CHOICES = [
  { value: "light", label: "Light theme", icon: SunIcon },
  { value: "dark", label: "Dark theme", icon: MoonIcon },
  { value: "system", label: "Match the system theme", icon: MonitorIcon },
] as const;

/** The three theme choices side by side; Settings has the same choice in words. */
export function ThemeSwitch({ className }: { className?: string }) {
  const { theme, setTheme } = usePreferences();
  return (
    <div role="group" aria-label="Colours" className={cn("flex overflow-hidden rounded-[var(--radius-control)] border border-rule bg-paper", className)}>
      {CHOICES.map(({ value, label, icon: ChoiceIcon }) => (
        <button
          key={value}
          type="button"
          title={label}
          aria-pressed={theme === value}
          onClick={() => setTheme(value)}
          className="flex h-8 flex-1 cursor-pointer items-center justify-center text-graphite hover:text-ink focus-visible:-outline-offset-2 aria-pressed:bg-ink aria-pressed:text-paper aria-pressed:focus-visible:outline-paper"
        >
          <ChoiceIcon size={18} aria-hidden="true" />
          <span className="sr-only">{label}</span>
        </button>
      ))}
    </div>
  );
}
