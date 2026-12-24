import type { ReactNode } from "react";

interface SettingsSectionProps {
  id: string;
  title: string;
  note: ReactNode;
  children: ReactNode;
}

/** One group of settings: what it is about on the left, the controls beside it, a hairline above. */
export function SettingsSection({ id, title, note, children }: SettingsSectionProps) {
  return (
    <section
      aria-labelledby={id}
      className="grid gap-x-10 gap-y-4 border-t border-rule py-6.5 first:border-ink @3xl:grid-cols-[13.75rem_minmax(0,35rem)]"
    >
      <div>
        <h2 id={id} className="text-lg font-medium">
          {title}
        </h2>
        <p className="mt-1 text-sm text-graphite">{note}</p>
      </div>
      <div className="grid min-w-0 content-start gap-4.5">{children}</div>
    </section>
  );
}
