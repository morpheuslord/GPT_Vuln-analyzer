import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

import { ThemeController, type ThemeChoice } from "./ThemeController";

const SINGLE_KEYS = "gva.shortcuts.single";

interface Preferences {
  theme: ThemeChoice;
  setTheme: (choice: ThemeChoice) => void;
  singleKeys: boolean;
  setSingleKeys: (on: boolean) => void;
}

const PreferencesContext = createContext<Preferences | null>(null);

function readSingleKeys(): boolean {
  try {
    return window.localStorage.getItem(SINGLE_KEYS) !== "off";
  } catch {
    return true;
  }
}

/** Theme and shortcut preferences, kept in localStorage. */
export function PreferencesProvider({ children, controller }: { children: ReactNode; controller?: ThemeController }) {
  const theme = useMemo(() => controller ?? new ThemeController(), [controller]);
  const [choice, setChoice] = useState<ThemeChoice>(() => theme.get());
  const [singleKeys, setSingle] = useState(readSingleKeys);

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
    try {
      window.localStorage.setItem(SINGLE_KEYS, on ? "on" : "off");
    } catch {
      // Not remembered, but still applies for this visit.
    }
    setSingle(on);
  }, []);

  const value = useMemo(() => ({ theme: choice, setTheme, singleKeys, setSingleKeys }), [choice, setTheme, singleKeys, setSingleKeys]);
  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>;
}

export function usePreferences(): Preferences {
  const value = useContext(PreferencesContext);
  if (!value) throw new Error("usePreferences needs a <PreferencesProvider> above it.");
  return value;
}
