/** The top-level pages, in navigation order, with their "g" shortcuts. */
export const PAGES = [
  { path: "/", label: "Runs", keys: "g r" },
  { path: "/launch", label: "Launch", keys: "g l" },
  { path: "/diff", label: "Diff", keys: "g d" },
  { path: "/scope", label: "Scope", keys: "g s" },
  { path: "/intel", label: "Intel", keys: "g i" },
  { path: "/settings", label: "Settings", keys: "g ," },
] as const;
