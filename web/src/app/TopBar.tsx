import { ListIcon } from "@phosphor-icons/react";
import { useState } from "react";
import { NavLink, useLocation } from "react-router";

import { cn } from "@/lib/cn";

import { ConnectionStatus } from "./ConnectionStatus";
import { PAGES } from "./pages";

const linkClass = ({ isActive }: { isActive: boolean }) =>
  cn(
    "inline-flex h-9 items-center border-b-2 px-0.5 text-base",
    isActive ? "border-ink font-medium text-ink" : "border-transparent text-graphite hover:text-ink",
  );

function Wordmark() {
  return (
    <a href="#/" className="inline-flex h-9 items-center gap-2 text-lg font-semibold tracking-[-0.02em] text-ink">
      <svg width="18" height="18" viewBox="0 0 32 32" aria-hidden="true">
        <path d="M15 4a12 12 0 0 0 0 24z" fill="var(--ink)" />
        <path d="M17 4a12 12 0 0 1 0 24z" fill="var(--pencil)" />
      </svg>
      gva
      <span className="sr-only">, runs</span>
    </a>
  );
}

/** The one bar at the top: wordmark, pages, search, connection. No sidebar. */
export function TopBar({ onSearch }: { onSearch: () => void }) {
  // The menu counts as open only on the page it was opened from, so navigating closes it.
  const [openOn, setOpenOn] = useState<string | null>(null);
  const location = useLocation();
  const menuOpen = openOn === location.pathname;
  const mod = typeof navigator !== "undefined" && navigator.platform.startsWith("Mac") ? "Cmd" : "Ctrl";

  const links = PAGES.map((page) => (
    <li key={page.path}>
      <NavLink to={page.path} end={page.path === "/"} className={linkClass}>
        {page.label}
      </NavLink>
    </li>
  ));

  return (
    <header className="sticky top-0 z-20 border-b border-rule bg-paper/95 backdrop-blur-[2px]">
      <div className="mx-auto flex h-14 max-w-[1440px] items-center gap-6 px-5 md:px-8">
        <Wordmark />
        <nav aria-label="Pages" className="hidden md:block">
          <ul className="flex items-center gap-5">{links}</ul>
        </nav>
        <div className="ml-auto flex items-center gap-2">
          <button
            type="button"
            onClick={onSearch}
            className="inline-flex h-8 items-center gap-3 rounded-[var(--radius-control)] border border-edge bg-sheet pr-1.5 pl-2.5 text-sm text-graphite hover:text-ink"
          >
            <span>Search or jump</span>
            <kbd className="rounded-[3px] border border-rule px-1 font-mono text-xs">{mod} K</kbd>
          </button>
          <span className="hidden lg:inline-flex">
            <ConnectionStatus />
          </span>
          <button
            type="button"
            className="inline-flex size-9 items-center justify-center rounded-[var(--radius-control)] text-ink hover:bg-pencil-wash md:hidden"
            aria-expanded={menuOpen}
            aria-controls="mobile-nav"
            onClick={() => setOpenOn(menuOpen ? null : location.pathname)}
          >
            <ListIcon size={20} aria-hidden="true" />
            <span className="sr-only">Pages</span>
          </button>
        </div>
      </div>
      <nav id="mobile-nav" aria-label="Pages" hidden={!menuOpen} className="border-t border-rule px-5 pb-3 md:hidden">
        <ul className="grid gap-1 pt-2">{links}</ul>
        <div className="mt-2">
          <ConnectionStatus />
        </div>
      </nav>
    </header>
  );
}
