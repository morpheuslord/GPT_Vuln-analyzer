import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

import { ThemeController, type ThemeChoice } from "./ThemeController";

const SINGLE_KEYS = "gva.shortcuts.single";
export const PROGRESS_ACTIVITY_KEY = "gva.progress.activity";
export const PROGRESS_VERBOSE_KEY = "gva.progress.verbose";

interface Preferences {
  theme: ThemeChoice;
  setTheme: (choice: ThemeChoice) => void;
  singleKeys: boolean;
  setSingleKeys: (on: boolean) => void;
  /** Show the live activity log under a run's progress. On unless turned off. */
  progressActivity: boolean;
  setProgressActivity: (on: boolean) => void;
  /** Show routine detail too: every finished task, pipeline stage words, event details. Off unless turned on. */
  progressVerbose: boolean;
  setProgressVerbose: (on: boolean) => void;
}

const PreferencesContext = createContext<Preferences | null>(null);

/** An on/off preference from localStorage; `fallback` when unset or storage is blocked. */
function readSwitch(key: string, fallback: boolean): boolean {
  try {
    const value = window.localStorage.getItem(key);
    return value === "on" ? true : value === "off" ? false : fallback;
  } catch {
    return fallback;
  }
}

function writeSwitch(key: string, on: boolean): void {
  try {
    window.localStorage.setItem(key, on ? "on" : "off");
  } catch {
    // Not remembered, but still applies for this visit.
  }
}

function readSingleKeys(): boolean {
  return readSwitch(SINGLE_KEYS, true);
}

/** Theme, shortcut and live-progress preferences, kept in localStorage. */
export function PreferencesProvider({ children, controller }: { children: ReactNode; controller?: ThemeController }) {
  const theme = useMemo(() => controller ?? new ThemeController(), [controller]);
  const [choice, setChoice] = useState<ThemeChoice>(() => theme.get());
  const [singleKeys, setSingle] = useState(readSingleKeys);
  const [progressActivity, setActivity] = useState(() => readSwitch(PROGRESS_ACTIVITY_KEY, true));
  const [progressVerbose, setVerbose] = useState(() => readSwitch(PROGRESS_VERBOSE_KEY, false));

  useEffect(() => {
    theme.apply();
    return theme.watch();
  }, [theme]);

  const setTheme = useCallback(
    (next: ThemeChoice) => {
      theme.set(next);
      setChoice(next);
    },
    [theme],
  );

  const setSingleKeys = useCallback((on: boolean) => {
    writeSwitch(SINGLE_KEYS, on);
    setSingle(on);
  }, []);
  const setProgressActivity = useCallback((on: boolean) => {
    writeSwitch(PROGRESS_ACTIVITY_KEY, on);
    setActivity(on);
  }, []);
  const setProgressVerbose = useCallback((on: boolean) => {
    writeSwitch(PROGRESS_VERBOSE_KEY, on);
    setVerbose(on);
  }, []);

  const value = useMemo(
    () => ({
      theme: choice,
      setTheme,
      singleKeys,
      setSingleKeys,
      progressActivity,
      setProgressActivity,
      progressVerbose,
      setProgressVerbose,
    }),
    [choice, setTheme, singleKeys, setSingleKeys, progressActivity, setProgressActivity, progressVerbose, setProgressVerbose],
  );
  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>;
}

export function usePreferences(): Preferences {
  const value = useContext(PreferencesContext);
  if (!value) throw new Error("usePreferences needs a <PreferencesProvider> above it.");
  return value;
}
