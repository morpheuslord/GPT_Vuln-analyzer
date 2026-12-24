import { useEffect, useRef } from "react";
import { Outlet, useNavigate } from "react-router";

import { useMediaQuery } from "@/lib/useMediaQuery";

import { CommandPalette, type PaletteHandle } from "./CommandPalette";
import { MobileBar } from "./MobileBar";
import { PAGES } from "./pages";
import { ShortcutHelp, type ShortcutHelpHandle } from "./ShortcutHelp";
import { Sidebar } from "./Sidebar";
import { useShortcut, useShortcutRegistry } from "./useShortcuts";

/** Page frame: skip link, sidebar (a top bar on phones), the routed page, and the two app-wide dialogs. */
export function Shell() {
  const palette = useRef<PaletteHandle>(null);
  const help = useRef<ShortcutHelpHandle>(null);
  const main = useRef<HTMLElement>(null);
  const navigate = useNavigate();
  const registry = useShortcutRegistry();
  // Only one of the two frames is in the page, so there is one search button and one list of pages.
  const narrow = useMediaQuery("(max-width: 767.98px)");
  const Frame = narrow ? MobileBar : Sidebar;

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
        className="sr-only z-30 rounded-[var(--radius-control)] bg-primary px-3 py-2 text-primary-ink focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Skip to content
      </a>
      <div className="md:flex">
        <Frame onSearch={() => palette.current?.open()} />
        <main ref={main} id="main" tabIndex={-1} className="min-w-0 flex-1 px-4 pt-6 pb-16 focus-visible:outline-none md:px-8 md:pt-9">
          <div className="mx-auto max-w-[1360px]">
            <Outlet />
          </div>
        </main>
      </div>
      <CommandPalette ref={palette} onShowShortcuts={() => help.current?.open()} />
      <ShortcutHelp ref={help} />
    </>
  );
}
