import { createContext, useContext, useEffect, useMemo, useRef, type ReactNode } from "react";

import { usePreferences } from "./preferences";
import { ShortcutRegistry } from "./shortcuts";

const ShortcutContext = createContext<ShortcutRegistry | null>(null);

/** Owns the app's one ShortcutRegistry and its single document keydown listener. */
export function ShortcutProvider({ children }: { children: ReactNode }) {
  const { singleKeys } = usePreferences();
  const enabled = useRef(singleKeys);
  enabled.current = singleKeys;
  const registry = useMemo(() => new ShortcutRegistry({ singleKeysEnabled: () => enabled.current }), []);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented) return;
      registry.handle(event);
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [registry]);

  return <ShortcutContext.Provider value={registry}>{children}</ShortcutContext.Provider>;
}

export function useShortcutRegistry(): ShortcutRegistry {
  const registry = useContext(ShortcutContext);
  if (!registry) throw new Error("useShortcut needs a <ShortcutProvider> above it.");
  return registry;
}

/** Register a shortcut for as long as the calling component is mounted. */
export function useShortcut(keys: string, label: string, run: () => void, enabled = true): void {
  const registry = useShortcutRegistry();
  const latest = useRef(run);
  latest.current = run;
  useEffect(() => {
    if (!enabled) return undefined;
    return registry.register(keys, label, () => latest.current());
  }, [registry, keys, label, enabled]);
}
