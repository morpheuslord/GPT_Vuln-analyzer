import { QueryClientProvider, type QueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { createHashRouter, RouterProvider } from "react-router";

import { GvaClient } from "@/api/client";
import { ClientProvider, makeQueryClient } from "@/api/queries";
import { TokenStore } from "@/api/token";

import { AnnouncerProvider } from "./announcer";
import { PreferencesProvider } from "./preferences";
import { buildRoutes } from "./routes";
import type { ThemeController } from "./ThemeController";
import { ShortcutProvider } from "./useShortcuts";

interface ProvidersProps {
  client: GvaClient;
  queryClient: QueryClient;
  theme?: ThemeController;
  children: ReactNode;
}

/** Everything a view needs above it. Tests wrap a memory router in the same providers. */
export function AppProviders({ client, queryClient, theme, children }: ProvidersProps) {
  return (
    <QueryClientProvider client={queryClient}>
      <ClientProvider client={client}>
        <PreferencesProvider controller={theme}>
          <ShortcutProvider>
            <AnnouncerProvider>{children}</AnnouncerProvider>
          </ShortcutProvider>
        </PreferencesProvider>
      </ClientProvider>
    </QueryClientProvider>
  );
}

export function App() {
  const [client] = useState(() => new GvaClient({ tokens: new TokenStore() }));
  const [queryClient] = useState(makeQueryClient);
  const [router] = useState(() => createHashRouter(buildRoutes()));
  return (
    <AppProviders client={client} queryClient={queryClient}>
      <RouterProvider router={router} />
    </AppProviders>
  );
}
