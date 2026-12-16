import { setupWorker } from "msw/browser";

import { MockApi } from "./handlers";

/**
 * Starts the mock API in the browser for `npm run dev:mock` and the Playwright smoke test.
 * `?mock=auth` in the page URL makes the mock demand a token ("demo-token").
 */
export async function startMockApi(): Promise<void> {
  const params = new URLSearchParams(window.location.search);
  const api = new MockApi({
    requireToken: params.get("mock") === "auth" ? "demo-token" : undefined,
    eventDelayMs: 50,
  });
  await setupWorker(...api.handlers()).start({ onUnhandledRequest: "bypass", quiet: true });
}
