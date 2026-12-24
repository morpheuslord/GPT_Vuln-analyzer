import { Link, useLocation } from "react-router";

import { Logo } from "@/components/Logo";
import { cn } from "@/lib/cn";

import { PAGES } from "./pages";

/** Which top-level page the address belongs to; a single run counts as part of Runs. -1 for none. */
export function usePageIndex(): number {
  const { pathname } = useLocation();
  return PAGES.findIndex((page) => page.path === pathname || (page.path === "/" && pathname.startsWith("/runs/")));
}

/** The page links, with icons. `labelClass` lets the folded sidebar hide the names from sight only. */
export function PageLinks({ labelClass, linkClass }: { labelClass?: string; linkClass?: string }) {
  const { pathname } = useLocation();
  const current = usePageIndex();
  return PAGES.map((page, index) => {
    const { icon: PageIcon } = page;
    return (
      <li key={page.path}>
        <Link
          to={page.path}
          title={page.label}
          aria-current={index !== current ? undefined : page.path === pathname ? "page" : "true"}
          className={cn(
            "relative flex h-9 items-center gap-2.5 rounded-[var(--radius-control)] px-2.5 text-graphite hover:text-ink aria-[current]:font-medium aria-[current]:text-ink",
            index !== current && "hover:bg-wash",
            linkClass,
          )}
        >
          <PageIcon size={18} aria-hidden="true" className="shrink-0" />
          <span className={labelClass}>{page.label}</span>
        </Link>
      </li>
    );
  });
}

export function Wordmark({ labelClass, className }: { labelClass?: string; className?: string }) {
  return (
    <a href="#/" className={cn("inline-flex h-9 items-center gap-2.5 text-lg font-semibold tracking-[-0.01em] text-ink", className)}>
      <Logo />
      <span className={labelClass}>gva</span>
      <span className="sr-only">, runs</span>
    </a>
  );
}

export function modifierKey(): string {
  return typeof navigator !== "undefined" && navigator.platform.startsWith("Mac") ? "Cmd" : "Ctrl";
}
