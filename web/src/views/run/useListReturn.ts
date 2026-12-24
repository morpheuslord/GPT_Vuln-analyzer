import { useLayoutEffect, useRef, type RefObject } from "react";

type IsEntry = (element: HTMLElement) => boolean;

/**
 * Where a finding takes the place of its list, going back must also put the keyboard back, on the
 * entry the finding was opened from. Returns the list's ref and a function to call before closing,
 * which says how to know that entry. It compares elements instead of building a selector, because
 * a fingerprint is text from the server.
 */
export function useListReturn<T extends HTMLElement>(open: boolean): [RefObject<T | null>, (isEntry: IsEntry) => void] {
  const list = useRef<T>(null);
  const wanted = useRef<IsEntry | null>(null);
  useLayoutEffect(() => {
    if (open || !wanted.current) return;
    const entries = list.current?.querySelectorAll<HTMLElement>("button, [tabindex]") ?? [];
    Array.from(entries).find(wanted.current)?.focus();
    wanted.current = null;
  }, [open]);
  return [
    list,
    (isEntry) => {
      wanted.current = isEntry;
    },
  ];
}
