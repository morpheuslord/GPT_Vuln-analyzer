import type { LaunchForm, LaunchValues } from "./LaunchForm";

export const LAST_LAUNCH_KEY = "gva.launch";

/** Where 2.0.1 and earlier kept the last launch, with everything that was typed into it. */
export const OLD_LAUNCH_KEY = "gva.launch.last";

/** What was typed into the last launch. It lives in this page only, next to the choices it belongs to. */
let typed: { choices: string; values: Partial<LaunchValues> } | null = null;

/** Remove what an earlier version left behind in this tab. Runs as soon as the app starts. */
export function forgetOldLaunch(): void {
  try {
    window.sessionStorage.removeItem(OLD_LAUNCH_KEY);
  } catch {
    // Storage is blocked, so there is nothing to remove either.
  }
}

/**
 * The last launch, so repeating a run needs little retyping (WCAG 3.3.7). Until the page is reloaded
 * that is the whole form without its secrets; after a reload it is only the choices, from storage.
 */
export function loadLast(): Partial<LaunchValues> {
  try {
    const raw = window.sessionStorage.getItem(LAST_LAUNCH_KEY);
    if (typed && typed.choices === raw) return typed.values;
    const parsed: unknown = raw ? JSON.parse(raw) : null;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return {};
    return parsed as Partial<LaunchValues>;
  } catch {
    return {};
  }
}

export function saveLast(form: LaunchForm): void {
  try {
    const choices = JSON.stringify(form.choices());
    window.sessionStorage.setItem(LAST_LAUNCH_KEY, choices);
    typed = { choices, values: form.remembered() };
  } catch {
    // Not remembered; the run still starts.
  }
}
