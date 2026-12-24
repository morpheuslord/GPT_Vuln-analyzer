import { ListIcon, MagnifyingGlassIcon, XIcon } from "@phosphor-icons/react";
import { useState } from "react";
import { useLocation } from "react-router";

import { ConnectionStatus } from "./ConnectionStatus";
import { PageLinks, Wordmark } from "./navigation";
import { ThemeSwitch } from "./ThemeSwitch";

/** The frame below 768px: a bar that stays at the top, with the pages in a menu under it. */
export function MobileBar({ onSearch }: { onSearch: () => void }) {
  // The menu counts as open only on the page it was opened from, so navigating closes it.
  const [openOn, setOpenOn] = useState<string | null>(null);
  const location = useLocation();
  const menuOpen = openOn === location.pathname;
  const MenuIcon = menuOpen ? XIcon : ListIcon;

  return (
    <header className="sticky top-0 z-20 border-b border-rule bg-sheet">
      <div className="flex h-14 items-center gap-3 px-4">
        <Wordmark />
        <button
          type="button"
          onClick={onSearch}
          className="ml-auto inline-flex h-10 cursor-pointer items-center gap-2 rounded-[var(--radius-control)] border border-edge bg-paper px-3 text-sm text-graphite"
        >
          <MagnifyingGlassIcon size={18} aria-hidden="true" />
          <span>Search</span>{" "}
          <span className="sr-only">or jump</span>
        </button>
        <button
          type="button"
          aria-expanded={menuOpen}
          aria-controls="mobile-nav"
          onClick={() => setOpenOn(menuOpen ? null : location.pathname)}
          className="-mr-2 inline-flex size-10 cursor-pointer items-center justify-center rounded-[var(--radius-control)] text-ink"
        >
          <MenuIcon size={22} aria-hidden="true" />
          <span className="sr-only">Pages</span>
        </button>
      </div>
      <nav id="mobile-nav" aria-label="Pages" hidden={!menuOpen} className="max-h-[calc(100dvh-3.5rem)] overflow-y-auto border-t border-rule px-4 pt-2 pb-4">
        <ul className="grid gap-0.5">
          <PageLinks linkClass="h-11 text-md aria-[current]:bg-wash" />
        </ul>
        <div className="mt-3 grid gap-3">
          <ConnectionStatus />
          <ThemeSwitch />
        </div>
      </nav>
    </header>
  );
}
