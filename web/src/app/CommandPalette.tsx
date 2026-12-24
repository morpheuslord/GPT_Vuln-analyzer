import { MagnifyingGlassIcon } from "@phosphor-icons/react";
import { Command } from "cmdk";
import { forwardRef, useEffect, useImperativeHandle, useRef, useState } from "react";
import { useNavigate } from "react-router";

import { useRuns } from "@/api/queries";
import { Kbd } from "@/components/ui/kbd";

import { usePreferences } from "./preferences";
import { PAGES } from "./pages";

export interface PaletteHandle {
  open: () => void;
}

const itemClass =
  "flex h-9 cursor-pointer items-center justify-between gap-3 rounded-[var(--radius-control)] px-2.5 text-base text-ink data-[selected=true]:bg-wash";
const groupClass =
  "[&_[cmdk-group-heading]]:px-2.5 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-sm [&_[cmdk-group-heading]]:text-graphite";
const iconClass = "shrink-0 text-graphite";

/**
 * "Search or jump": pages, recent runs and a few actions, opened with Ctrl/Cmd+K.
 * A native modal <dialog> handles focus trapping, Escape and the inert background
 * without injecting styles (the server's CSP forbids that).
 */
export const CommandPalette = forwardRef<PaletteHandle, { onShowShortcuts: () => void }>(function CommandPalette(
  { onShowShortcuts },
  ref,
) {
  const dialog = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const returnFocus = useRef<HTMLElement | null>(null);
  const [isOpen, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  const navigate = useNavigate();
  const { setTheme } = usePreferences();
  const runs = useRuns(isOpen);

  useImperativeHandle(ref, () => ({
    open: () => {
      returnFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      setSearch("");
      dialog.current?.showModal();
      setOpen(true);
    },
  }));

  useEffect(() => {
    const node = dialog.current;
    if (!node) return undefined;
    const onClose = () => {
      setOpen(false);
      returnFocus.current?.focus();
    };
    node.addEventListener("close", onClose);
    return () => node.removeEventListener("close", onClose);
  }, []);

  // The search box only renders once the dialog is open, after showModal() has already placed
  // focus. Move focus into it so Ctrl/Cmd+K and typing work in one go, and Escape reaches the dialog.
  useEffect(() => {
    if (isOpen) input.current?.focus();
  }, [isOpen]);

  const run = (action: () => void) => {
    dialog.current?.close();
    action();
  };

  return (
    // The handlers below are not the way in: a click on the backdrop and Escape both only close
    // the modal, which the keyboard can always do. jsx-a11y cannot tell that from a fake button.
    // eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions
    <dialog
      ref={dialog}
      aria-label="Search or jump"
      className="mx-auto mt-[12vh] w-[min(36rem,calc(100vw-2rem))] rounded-[var(--radius-panel)] border border-edge bg-paper p-0 text-ink shadow-[var(--shadow-float)] open:animate-appear"
      onClick={(event) => {
        if (event.target === dialog.current) dialog.current?.close();
      }}
      onKeyDown={(event) => {
        if (event.key !== "Escape") return;
        event.preventDefault();
        dialog.current?.close();
      }}
    >
      {isOpen ? (
        <Command label="Search or jump" loop>
          <div className="flex items-center gap-2.5 border-b border-rule px-4">
            <MagnifyingGlassIcon size={18} aria-hidden="true" className={iconClass} />
            <Command.Input
              ref={input}
              value={search}
              onValueChange={setSearch}
              placeholder="Go to a page, a run or an action"
              className="h-13 w-full bg-transparent text-md text-ink placeholder:text-graphite focus-visible:outline-none"
            />
          </div>
          <Command.List className="max-h-[50vh] overflow-y-auto p-2">
            <Command.Empty className="px-2.5 py-3 text-graphite">Nothing matches “{search}”.</Command.Empty>
            <Command.Group heading="Pages" className={groupClass}>
              {PAGES.map((page) => (
                <Command.Item key={page.path} value={`page ${page.label}`} className={itemClass} onSelect={() => run(() => navigate(page.path))}>
                  <span className="flex items-center gap-2.5">
                    <page.icon size={18} aria-hidden="true" className={iconClass} />
                    {page.label}
                  </span>
                  <span className="flex gap-1">
                    {page.keys.split(" ").map((key) => (
                      <Kbd key={key}>{key}</Kbd>
                    ))}
                  </span>
                </Command.Item>
              ))}
            </Command.Group>
            {runs.data?.length ? (
              <Command.Group heading="Recent runs" className={groupClass}>
                {runs.data.slice(0, 8).map((item) => (
                  <Command.Item
                    key={item.run_id}
                    value={`run ${item.name} ${item.run_id}`}
                    className={itemClass}
                    onSelect={() => run(() => navigate(`/runs/${encodeURIComponent(item.run_id)}`))}
                  >
                    <bdi className="truncate">{item.name}</bdi>
                    <span className="font-mono text-sm text-graphite">{item.run_id}</span>
                  </Command.Item>
                ))}
              </Command.Group>
            ) : null}
            <Command.Group heading="Actions" className={groupClass}>
              <Command.Item value="theme light" className={itemClass} onSelect={() => run(() => setTheme("light"))}>
                Use the light theme
              </Command.Item>
              <Command.Item value="theme dark" className={itemClass} onSelect={() => run(() => setTheme("dark"))}>
                Use the dark theme
              </Command.Item>
              <Command.Item value="theme system" className={itemClass} onSelect={() => run(() => setTheme("system"))}>
                Match the system theme
              </Command.Item>
              <Command.Item value="keyboard shortcuts help" className={itemClass} onSelect={() => run(onShowShortcuts)}>
                <span>Show keyboard shortcuts</span>
                <Kbd>?</Kbd>
              </Command.Item>
            </Command.Group>
          </Command.List>
        </Command>
      ) : null}
    </dialog>
  );
});
