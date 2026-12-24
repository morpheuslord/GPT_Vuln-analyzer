import type { LaunchForm, LaunchValues } from "./LaunchForm";

export const LAST_LAUNCH_KEY = "gva.launch";

/** Where 2.0.1 and earlier kept the last launch, secret tool inputs included. */
export const OLD_LAUNCH_KEY = "gva.launch.last";

/** Remove what an earlier version left behind in this tab. Runs as soon as the app starts. */
export function forgetOldLaunch(): void {
  try {
    window.sessionStorage.removeItem(OLD_LAUNCH_KEY);
  } catch {
    // Storage is blocked, so there is nothing to remove either.
  }
}

/** The last launch's values, so repeating a run needs no retyping (WCAG 3.3.7). Never a secret. */
export function loadLast(): Partial<LaunchValues> {
  try {
    const raw = window.sessionStorage.getItem(LAST_LAUNCH_KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : null;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return {};
    const values = { ...(parsed as Partial<LaunchValues>) };
    delete values.mfa;
    return values;
  } catch {
    return {};
  }
}

export function saveLast(form: LaunchForm): void {
  try {
    window.sessionStorage.setItem(LAST_LAUNCH_KEY, JSON.stringify(form.remembered()));
  } catch {
    // Not remembered; the run still starts.
  }
}
