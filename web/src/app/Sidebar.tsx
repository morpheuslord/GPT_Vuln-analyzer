import { MagnifyingGlassIcon, SidebarSimpleIcon } from "@phosphor-icons/react";

import { Kbd } from "@/components/ui/kbd";
import { cn } from "@/lib/cn";

import { ConnectionStatus } from "./ConnectionStatus";
import { modifierKey, PageLinks, usePageIndex, Wordmark } from "./navigation";
import { usePreferences } from "./preferences";
import { ThemeSwitch } from "./ThemeSwitch";

/**
 * The frame's left side from 768px up: wordmark, search, pages, connection and theme. It folds
 * to icons when the reader asks for that, and always between 768 and 1024px, where pages need
 * the room. Folded names stay in the page for screen readers and as tooltips.
 */
export function Sidebar({ onSearch }: { onSearch: () => void }) {
  const { sidebarOpen: open, setSidebarOpen } = usePreferences();
  const current = usePageIndex();
  const label = open ? "max-lg:sr-only" : "sr-only";
  const centre = open ? "max-lg:justify-center max-lg:px-0" : "justify-center px-0";

  return (
    <header
      className={cn(
        "sticky top-0 z-20 flex h-dvh shrink-0 flex-col gap-4 overflow-y-auto border-r border-rule bg-sheet px-3 pt-5 pb-3",
        open ? "w-15 lg:w-52" : "w-15",
      )}
    >
      <Wordmark labelClass={label} className={cn("px-2", centre)} />
      <button
        type="button"
        onClick={onSearch}
        className={cn(
          "flex h-9 shrink-0 cursor-pointer items-center gap-2 rounded-[var(--radius-control)] border border-edge bg-paper pr-2 pl-2.5 text-sm text-graphite hover:border-ink hover:text-ink",
          centre,
        )}
      >
        <MagnifyingGlassIcon size={18} aria-hidden="true" className="shrink-0" />
        <span className={label}>Search</span>{" "}
        <span className="sr-only">or jump</span>
        <Kbd className={cn("ml-auto", open ? "max-lg:hidden" : "hidden")}>{modifierKey()} K</Kbd>
      </button>
      <nav aria-label="Pages" className="relative">
        {current >= 0 ? (
          <span
            aria-hidden="true"
            style={{ transform: `translateY(${current * 2.375}rem)` }}
            className="absolute inset-x-0 top-0 h-9 rounded-[var(--radius-control)] border-l-[3px] border-ink bg-wash transition-transform duration-300 ease-out"
          />
        ) : null}
        <ul className="grid gap-0.5">
          <PageLinks labelClass={label} linkClass={centre} />
        </ul>
      </nav>
      <div className="mt-auto grid gap-2.5">
        <ConnectionStatus labelClass={label} className={centre} />
        <ThemeSwitch className={open ? "max-lg:grid" : "grid"} />
        <button
          type="button"
          onClick={() => setSidebarOpen(!open)}
          className={cn(
            "hidden h-8 cursor-pointer items-center gap-2.5 rounded-[var(--radius-control)] px-2 text-sm text-graphite hover:bg-wash hover:text-ink lg:flex",
            !open && "justify-center px-0",
          )}
        >
          <SidebarSimpleIcon size={18} aria-hidden="true" className="shrink-0" />
          <span className={open ? undefined : "sr-only"}>{open ? "Fold sidebar" : "Unfold sidebar"}</span>
        </button>
      </div>
    </header>
  );
}
