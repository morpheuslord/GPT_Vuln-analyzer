import { useEffect, useRef, type ReactNode } from "react";

interface PageHeaderProps {
  title: string;
  /** A short line under the title; plain words about what the page is for. */
  lede?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
}

/**
 * Every page starts here: it sets the document title and, after in-app navigation,
 * takes focus so keyboard and screen reader users land at the top of the new page.
 */
export function PageHeader({ title, lede, actions, children }: PageHeaderProps) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    document.title = `${title} | GVA`;
    if (document.activeElement && document.activeElement !== document.body) {
      heading.current?.focus({ preventScroll: false });
    }
  }, [title]);
  return (
    <header className="flex flex-wrap items-end justify-between gap-x-8 gap-y-4 pb-7">
      <div className="min-w-0">
        <h1 ref={heading} tabIndex={-1} className="text-[1.875rem] leading-[2.125rem] font-medium tracking-[-0.015em] [overflow-wrap:anywhere] focus-visible:outline-none md:text-2xl">
          {title}
        </h1>
        {lede ? <p className="mt-1.5 max-w-[66ch] text-graphite">{lede}</p> : null}
        {children}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </header>
  );
}
