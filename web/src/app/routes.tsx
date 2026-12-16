import type { RouteObject } from "react-router";

import { DiffView } from "@/views/diff/DiffView";
import { IntelView } from "@/views/intel/IntelView";
import { LaunchView } from "@/views/launch/LaunchView";
import { RunView } from "@/views/run/RunView";
import { RunsView } from "@/views/runs/RunsView";
import { ScopeView } from "@/views/scope/ScopeView";
import { SettingsView } from "@/views/settings/SettingsView";

import { NotFound } from "./NotFound";
import { Shell } from "./Shell";

/**
 * Hash routes (`#/runs/r-1`), so the SPA's paths never collide with the API's own
 * `/runs/...` routes on the same origin and the server needs no fallback for deep links.
 */
export function buildRoutes(): RouteObject[] {
  return [
    {
      element: <Shell />,
      children: [
        { path: "/", element: <RunsView /> },
        { path: "/launch", element: <LaunchView /> },
        { path: "/runs/:runId", element: <RunView /> },
        { path: "/diff", element: <DiffView /> },
        { path: "/scope", element: <ScopeView /> },
        { path: "/intel", element: <IntelView /> },
        { path: "/settings", element: <SettingsView /> },
        { path: "*", element: <NotFound /> },
      ],
    },
  ];
}
