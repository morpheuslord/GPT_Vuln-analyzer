export type ThemeChoice = "light" | "dark" | "system";
export type ResolvedTheme = "light" | "dark";

const KEY = "gva.theme";
const DARK_QUERY = "(prefers-color-scheme: dark)";

type MediaLookup = (query: string) => MediaQueryList;

/**
 * Light, dark or follow the system. Writes `data-theme` on the root element (the CSS
 * tokens key off it) and remembers the choice in localStorage, which public/theme-init.js
 * reads before the first paint.
 */
export class ThemeController {
  constructor(
    private readonly root: HTMLElement = document.documentElement,
    private readonly storage: Storage | null = ThemeController.defaultStorage(),
    private readonly media: MediaLookup | null = typeof window.matchMedia === "function" ? window.matchMedia.bind(window) : null,
  ) {}

  private static defaultStorage(): Storage | null {
    try {
      return window.localStorage;
    } catch {
      return null;
    }
  }

  get(): ThemeChoice {
    const stored = this.storage?.getItem(KEY);
    return stored === "light" || stored === "dark" || stored === "system" ? stored : "system";
  }

  set(choice: ThemeChoice): void {
    this.storage?.setItem(KEY, choice);
    this.apply();
  }

  resolved(): ResolvedTheme {
    const choice = this.get();
    if (choice !== "system") return choice;
    return this.media?.(DARK_QUERY).matches ? "dark" : "light";
  }

  apply(): void {
    this.root.setAttribute("data-theme", this.resolved());
  }

  /** Re-apply when the system theme changes. Returns a function that stops watching. */
  watch(onChange?: (theme: ResolvedTheme) => void): () => void {
    const list = this.media?.(DARK_QUERY);
    if (!list) return () => undefined;
    const listener = () => {
      if (this.get() !== "system") return;
      this.apply();
      onChange?.(this.resolved());
    };
    list.addEventListener("change", listener);
    return () => list.removeEventListener("change", listener);
  }
}
