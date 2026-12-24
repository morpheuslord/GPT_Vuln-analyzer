import { forwardRef, useImperativeHandle, useRef, useState } from "react";

import { Button } from "@/components/ui/button";
import { Kbd } from "@/components/ui/kbd";

import { modifierKey } from "./navigation";
import { usePreferences } from "./preferences";
import { useShortcutRegistry } from "./useShortcuts";

export interface ShortcutHelpHandle {
  open: () => void;
}

/** "g r" becomes two keycaps; "mod+k" becomes one for the modifier and one for the key. */
function Keys({ keys }: { keys: string }) {
  const caps = keys.split(" ").flatMap((key) => (key.startsWith("mod+") ? [modifierKey(), key.slice(4).toUpperCase()] : [key]));
  const joiner = keys.includes(" ") ? " then " : " and ";
  return (
    <span className="inline-flex gap-1">
      {caps.map((cap, index) => (
        <span key={cap}>
          {index ? <span className="sr-only">{joiner}</span> : null}
          <Kbd>{cap}</Kbd>
        </span>
      ))}
    </span>
  );
}

/** Lists every shortcut currently registered, so the list is never out of date. */
export const ShortcutHelp = forwardRef<ShortcutHelpHandle>(function ShortcutHelp(_props, ref) {
  const dialog = useRef<HTMLDialogElement>(null);
  const registry = useShortcutRegistry();
  const { singleKeys } = usePreferences();
  const [, rerender] = useState(0);

  useImperativeHandle(ref, () => ({
    open: () => {
      rerender((n) => n + 1);
      dialog.current?.showModal();
    },
  }));

  return (
    <dialog
      ref={dialog}
      aria-labelledby="shortcut-help-title"
      className="mx-auto mt-[12vh] w-[min(30rem,calc(100vw-2rem))] rounded-[var(--radius-panel)] border border-edge bg-paper p-5 text-ink shadow-[var(--shadow-float)] open:animate-appear"
    >
      <h2 id="shortcut-help-title" className="text-lg font-medium">
        Keyboard shortcuts
      </h2>
      {!singleKeys ? (
        <p className="mt-2 text-graphite">Single-key shortcuts are off. Turn them on in Settings.</p>
      ) : null}
      <table className="mt-4 w-full text-left">
        <thead className="sr-only">
          <tr>
            <th scope="col">Keys</th>
            <th scope="col">Action</th>
          </tr>
        </thead>
        <tbody>
          {registry
            .list()
            .filter((s) => singleKeys || !s.single)
            .map((s) => (
              <tr key={s.keys} className="border-b border-rule last:border-0">
                <td className="w-28 py-2 pr-4 whitespace-nowrap">
                  <Keys keys={s.keys} />
                </td>
                <td className="py-2">{s.label}</td>
              </tr>
            ))}
        </tbody>
      </table>
      <form method="dialog" className="mt-5 flex justify-end">
        <Button type="submit">Close</Button>
      </form>
    </dialog>
  );
});
