import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

import { ThemeController, type ThemeChoice } from "./ThemeController";

const SINGLE_KEYS = "gva.shortcuts.single";
export const MOTION_KEY = "gva.motion";
export const DENSITY_KEY = "gva.density";
export const SIDEBAR_KEY = "gva.sidebar";
export const PROGRESS_ACTIVITY_KEY = "gva.progress.activity";
export const PROGRESS_VERBOSE_KEY = "gva.progress.verbose";

/** Animations: follow the system's reduced-motion setting, or always off. */
export type MotionChoice = "system" | "off";
/** How tall the rows of the findings lists are. */
export type Density = "comfortable" | "compact";

interface Preferences {
  theme: ThemeChoice;
  setTheme: (choice: ThemeChoice) => void;
  motion: MotionChoice;
  setMotion: (choice: MotionChoice) => void;
  density: Density;
  setDensity: (density: Density) => void;
  /** The sidebar shows page names; off leaves the icons only. */
  sidebarOpen: boolean;
  setSidebarOpen: (open: boolean) => void;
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

/** A stored word, or `fallback` when it is unset, unknown or storage is blocked. */
function readWord<T extends string>(key: string, known: readonly T[], fallback: T): T {
  try {
    const value = window.localStorage.getItem(key);
    return known.find((word) => word === value) ?? fallback;
  } catch {
    return fallback;
  }
}

function writeWord(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Not remembered, but still applies for this visit.
  }
}

/** Put the motion choice where the CSS and `motionAllowed` read it. */
function applyMotion(choice: MotionChoice): void {
  if (choice === "off") document.documentElement.dataset.motion = "off";
  else delete document.documentElement.dataset.motion;
}

function readSingleKeys(): boolean {
  return readSwitch(SINGLE_KEYS, true);
}

/** Theme, motion, density, sidebar, shortcut and live-progress preferences, kept in localStorage. */
export function PreferencesProvider({ children, controller }: { children: ReactNode; controller?: ThemeController }) {
  const theme = useMemo(() => controller ?? new ThemeController(), [controller]);
  const [choice, setChoice] = useState<ThemeChoice>(() => theme.get());
  const [motion, setMotionChoice] = useState<MotionChoice>(() => readWord(MOTION_KEY, ["system", "off"], "system"));
  const [density, setDensityChoice] = useState<Density>(() => readWord(DENSITY_KEY, ["comfortable", "compact"], "comfortable"));
  const [sidebarOpen, setSidebar] = useState(() => readSwitch(SIDEBAR_KEY, true));
  const [singleKeys, setSingle] = useState(readSingleKeys);
  const [progressActivity, setActivity] = useState(() => readSwitch(PROGRESS_ACTIVITY_KEY, true));
  const [progressVerbose, setVerbose] = useState(() => readSwitch(PROGRESS_VERBOSE_KEY, false));

  useEffect(() => {
    theme.apply();
    return theme.watch();
  }, [theme]);

  useEffect(() => applyMotion(motion), [motion]);

  const setTheme = useCallback(
    (next: ThemeChoice) => {
      theme.set(next);
      setChoice(next);
    },
    [theme],
  );

  const setMotion = useCallback((next: MotionChoice) => {
    writeWord(MOTION_KEY, next);
    // Applied here too, so an animation started by this same change already sees it.
    applyMotion(next);
    setMotionChoice(next);
  }, []);
  const setDensity = useCallback((next: Density) => {
    writeWord(DENSITY_KEY, next);
    setDensityChoice(next);
  }, []);
  const setSidebarOpen = useCallback((open: boolean) => {
    writeSwitch(SIDEBAR_KEY, open);
    setSidebar(open);
  }, []);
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
      motion,
      setMotion,
      density,
      setDensity,
      sidebarOpen,
      setSidebarOpen,
      singleKeys,
      setSingleKeys,
      progressActivity,
      setProgressActivity,
      progressVerbose,
      setProgressVerbose,
    }),
    [choice, setTheme, motion, setMotion, density, setDensity, sidebarOpen, setSidebarOpen, singleKeys, setSingleKeys, progressActivity, setProgressActivity, progressVerbose, setProgressVerbose],
  );
  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>;
}

export function usePreferences(): Preferences {
  const value = useContext(PreferencesContext);
  if (!value) throw new Error("usePreferences needs a <PreferencesProvider> above it.");
  return value;
}

/** The row height choice, or the default where no provider is above (a list shown on its own). */
export function useDensity(): Density {
  return useContext(PreferencesContext)?.density ?? "comfortable";
}
