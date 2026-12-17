/**
 * The LLM providers GVA knows, by the keys the server uses (`gva.llm.providers`). The API
 * only says which of them are usable; these names are for display.
 */
export const KNOWN_PROVIDERS = ["openai", "claude", "gemini", "ollama"] as const;
export type ProviderKey = (typeof KNOWN_PROVIDERS)[number];

const LABELS: Record<ProviderKey, string> = {
  openai: "OpenAI",
  claude: "Claude",
  gemini: "Gemini",
  ollama: "Ollama (local)",
};

/** A provider's display name; an unknown key from a newer server is shown as sent. */
export function providerLabel(key: string): string {
  return (LABELS as Record<string, string>)[key] ?? key;
}
