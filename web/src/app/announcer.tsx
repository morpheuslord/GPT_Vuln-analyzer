import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from "react";

type Announce = (message: string, urgency?: "polite" | "assertive") => void;

const AnnouncerContext = createContext<Announce>(() => undefined);

/**
 * Two visually hidden live regions so views can tell screen reader users about changes
 * they did not cause (filter counts, a stage finishing, a run failing).
 */
export function AnnouncerProvider({ children }: { children: ReactNode }) {
  const [polite, setPolite] = useState("");
  const [assertive, setAssertive] = useState("");
  const flip = useRef(false);

  const announce = useCallback<Announce>((message, urgency = "polite") => {
    // Alternating a trailing no-break space makes repeated identical messages announce again.
    flip.current = !flip.current;
    const text = flip.current ? message : `${message}\u00a0`;
    if (urgency === "assertive") setAssertive(text);
    else setPolite(text);
  }, []);

  const value = useMemo(() => announce, [announce]);
  return (
    <AnnouncerContext.Provider value={value}>
      {children}
      <div className="sr-only" role="status" aria-live="polite" aria-atomic="true" data-testid="announcer-polite">
        {polite}
      </div>
      <div className="sr-only" role="alert" aria-live="assertive" aria-atomic="true">
        {assertive}
      </div>
    </AnnouncerContext.Provider>
  );
}

export function useAnnounce(): Announce {
  return useContext(AnnouncerContext);
}
