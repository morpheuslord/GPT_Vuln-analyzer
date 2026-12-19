export interface Shortcut {
  /** "mod+k", "?", "j", "Escape" or a two-key sequence like "g r". */
  keys: string;
  label: string;
  run: () => void;
  /** True for shortcuts made only of character keys, which WCAG 2.1.4 lets users turn off. */
  single: boolean;
}

interface Options {
  singleKeysEnabled?: () => boolean;
  now?: () => number;
  /** How long the second key of a sequence may wait. */
  sequenceMs?: number;
}

function isEditable(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  const tag = target.tagName;
  if (tag === "TEXTAREA" || tag === "SELECT") return true;
  if (tag !== "INPUT") return false;
  const type = (target as HTMLInputElement).type;
  return !["checkbox", "radio", "button", "submit", "reset", "range", "color"].includes(type);
}

/**
 * One place for every keyboard shortcut. Ignores keys typed into text fields (except
 * Escape and Ctrl/Cmd combinations), supports "g then r" sequences, and can switch off
 * all character-only shortcuts for people whose speech or switch software types keys.
 */
export class ShortcutRegistry {
  private readonly shortcuts: Shortcut[] = [];
  private pending: { key: string; at: number } | null = null;
  private singleKeysEnabled: () => boolean;
  private readonly now: () => number;
  private readonly sequenceMs: number;

  constructor(options: Options = {}) {
    this.singleKeysEnabled = options.singleKeysEnabled ?? (() => true);
    this.now = options.now ?? (() => Date.now());
    this.sequenceMs = options.sequenceMs ?? 1000;
  }

  /** Turn single-key shortcuts on or off; replaces the `singleKeysEnabled` option. */
  setSingleKeys(on: boolean): void {
    this.singleKeysEnabled = () => on;
  }

  register(keys: string, label: string, run: () => void): () => void {
    const shortcut: Shortcut = { keys, label, run, single: !keys.includes("mod+") && keys !== "Escape" };
    this.shortcuts.push(shortcut);
    return () => {
      const index = this.shortcuts.indexOf(shortcut);
      if (index >= 0) this.shortcuts.splice(index, 1);
    };
  }

  list(): Shortcut[] {
    const seen = new Set<string>();
    return this.shortcuts.filter((s) => !seen.has(s.keys) && seen.add(s.keys));
  }

  /** Handle a keydown. Returns true (and prevents the default) when a shortcut ran. */
  handle(event: KeyboardEvent): boolean {
    if (event.isComposing || event.altKey) return false;
    const token = ShortcutRegistry.token(event);
    if (!token) return false;
    const editable = isEditable(event.target);
    if (editable && token !== "Escape" && !token.startsWith("mod+")) return false;

    const singleOff = !this.singleKeysEnabled();
    const usable = (s: Shortcut) => !(singleOff && s.single);

    if (this.pending && this.now() - this.pending.at <= this.sequenceMs) {
      const sequence = this.find(`${this.pending.key} ${token}`, usable);
      this.pending = null;
      if (sequence) return this.fire(sequence, event);
    }
    this.pending = null;

    const direct = this.find(token, usable);
    if (direct) return this.fire(direct, event);
    if (this.shortcuts.some((s) => usable(s) && s.keys.startsWith(`${token} `))) {
      this.pending = { key: token, at: this.now() };
      return true;
    }
    return false;
  }

  private find(keys: string, usable: (s: Shortcut) => boolean): Shortcut | undefined {
    // The most recently registered wins, so a view can override a global shortcut.
    return [...this.shortcuts].reverse().find((s) => s.keys === keys && usable(s));
  }

  private fire(shortcut: Shortcut, event: KeyboardEvent): boolean {
    event.preventDefault();
    shortcut.run();
    return true;
  }

  private static token(event: KeyboardEvent): string | null {
    const key = event.key;
    if (!key || key === "Shift" || key === "Control" || key === "Meta" || key === "Alt") return null;
    if (event.ctrlKey || event.metaKey) return `mod+${key.toLowerCase()}`;
    return key;
  }
}
