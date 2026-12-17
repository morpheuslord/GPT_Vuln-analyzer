import { useEffect, useRef } from "react";
import { Outlet, useNavigate } from "react-router";

import { CommandPalette, type PaletteHandle } from "./CommandPalette";
import { PAGES } from "./pages";
import { ShortcutHelp, type ShortcutHelpHandle } from "./ShortcutHelp";
import { TopBar } from "./TopBar";
import { useShortcut, useShortcutRegistry } from "./useShortcuts";

/** Page frame: skip link, top bar, the routed page, and the two app-wide dialogs. */
export function Shell() {
  const palette = useRef<PaletteHandle>(null);
  const help = useRef<ShortcutHelpHandle>(null);
  const main = useRef<HTMLElement>(null);
  const navigate = useNavigate();
  const registry = useShortcutRegistry();

  useShortcut("mod+k", "Search or jump", () => palette.current?.open());
  useShortcut("?", "Show keyboard shortcuts", () => help.current?.open());

  useEffect(() => {
    const off = PAGES.map((page) => registry.register(page.keys, `Go to ${page.label}`, () => navigate(page.path)));
    return () => off.forEach((unregister) => unregister());
  }, [registry, navigate]);

  return (
    <>
      <a
        href="#main"
        onClick={(event) => {
          // Hash routing owns the fragment, so move focus by hand instead of following the link.
          event.preventDefault();
          main.current?.focus();
        }}
        className="sr-only z-30 rounded-[var(--radius-control)] bg-pencil px-3 py-2 text-pencil-ink focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Skip to content
      </a>
      <TopBar onSearch={() => palette.current?.open()} />
      <main ref={main} id="main" tabIndex={-1} className="mx-auto max-w-[1440px] px-5 pt-8 pb-16 focus-visible:outline-none md:px-8">
        <Outlet />
      </main>
      <CommandPalette ref={palette} onShowShortcuts={() => help.current?.open()} />
      <ShortcutHelp ref={help} />
    </>
  );
}
