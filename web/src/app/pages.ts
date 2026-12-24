import { CrosshairIcon, DatabaseIcon, GearSixIcon, GitDiffIcon, ListChecksIcon, PlayIcon, type Icon } from "@phosphor-icons/react";

interface Page {
  path: string;
  label: string;
  /** Its "g" shortcut. */
  keys: string;
  icon: Icon;
}

/** The top-level pages, in navigation order. */
export const PAGES: readonly Page[] = [
  { path: "/", label: "Runs", keys: "g r", icon: ListChecksIcon },
  { path: "/launch", label: "Launch", keys: "g l", icon: PlayIcon },
  { path: "/diff", label: "Diff", keys: "g d", icon: GitDiffIcon },
  { path: "/scope", label: "Scope", keys: "g s", icon: CrosshairIcon },
  { path: "/intel", label: "Intel", keys: "g i", icon: DatabaseIcon },
  { path: "/settings", label: "Settings", keys: "g ,", icon: GearSixIcon },
];
