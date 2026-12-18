import { QueryClient } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createHashRouter, RouterProvider } from "react-router";
import { onTestFinished } from "vitest";

import { GvaClient } from "@/api/client";
import { TokenStore } from "@/api/token";
import { AppProviders } from "@/app/App";
import { buildRoutes } from "@/app/routes";
import { ThemeController } from "@/app/ThemeController";
import { TEST_ORIGIN } from "@/mocks/node";

/** Render the whole app at `path` against the MSW mock server, as a user would see it. */
export function renderRoute(path: string) {
  const client = new GvaClient({ baseUrl: TEST_ORIGIN, tokens: new TokenStore(window.sessionStorage), timeoutMs: 2_000 });
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  // The app routes on the hash (see App.tsx), so the tests do too: links then carry the same
  // "#/..." hrefs a user sees, and the start page comes from the address like it does in a browser.
  window.history.replaceState(null, "", `#${path}`);
  const router = createHashRouter(buildRoutes());
  // A hash router listens to the window; stop it with the test so it cannot react to the next one.
  onTestFinished(() => router.dispose());
  const theme = new ThemeController(document.documentElement, window.localStorage, window.matchMedia.bind(window));
  const user = userEvent.setup();
  const view = render(
    <AppProviders client={client} queryClient={queryClient} theme={theme}>
      <RouterProvider router={router} />
    </AppProviders>,
  );
  return { ...view, user, router, client, queryClient };
}
