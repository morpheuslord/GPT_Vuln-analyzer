const KEY = "gva.token";

/**
 * Holds the API bearer token for this browser tab only (sessionStorage), so closing the
 * tab forgets it. Tokens never go into a URL or into localStorage.
 *
 * HTTP header values must be visible ASCII, so anything else is refused up front instead
 * of failing later inside fetch with a confusing error.
 */
export class TokenStore {
  private readonly storage: Storage | null;

  constructor(storage: Storage | null = TokenStore.defaultStorage()) {
    this.storage = storage;
  }

  private static defaultStorage(): Storage | null {
    try {
      return globalThis.sessionStorage ?? null;
    } catch {
      // Some privacy modes throw on access; the UI then simply cannot remember a token.
      return null;
    }
  }

  get(): string | null {
    const value = this.storage?.getItem(KEY) ?? null;
    return value && TokenStore.isValid(value) ? value : null;
  }

  set(token: string): void {
    const value = token.trim();
    if (!TokenStore.isValid(value)) {
      throw new RangeError("A token is one line of visible characters with no spaces.");
    }
    this.storage?.setItem(KEY, value);
  }

  clear(): void {
    this.storage?.removeItem(KEY);
  }

  static isValid(value: string): boolean {
    return value.length > 0 && value.length <= 4096 && /^[\x21-\x7e]+$/.test(value);
  }
}
