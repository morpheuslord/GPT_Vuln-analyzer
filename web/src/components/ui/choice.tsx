import { useId, type InputHTMLAttributes, type ReactNode } from "react";

import { cn } from "@/lib/cn";

interface ChoiceProps extends Omit<InputHTMLAttributes<HTMLInputElement>, "type"> {
  /** A switch is a checkbox that takes effect at once; its role stays "checkbox". */
  kind: "check" | "radio" | "switch";
  label: ReactNode;
  hint?: ReactNode;
  /** Draw it as a tile whose whole face is the target, for a choice that shapes the page. */
  tile?: boolean;
}

/** A checkbox, radio or switch with its label and an optional line of help, wired together. */
export function Choice({ kind, label, hint, tile = false, className, id: fixedId, disabled, ...props }: ChoiceProps) {
  const generated = useId();
  const id = fixedId ?? generated;
  const hintId = hint ? `${id}-hint` : undefined;
  return (
    <div
      className={cn(
        "flex items-start gap-2.5",
        tile &&
          "relative rounded-[8px] border border-edge px-3.5 py-3 transition-colors duration-100 has-checked:border-ink has-checked:shadow-[inset_0_0_0_1px_var(--ink)] has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-ink",
        tile && !disabled && "hover:border-ink",
        className,
      )}
    >
      <input
        id={id}
        type={kind === "radio" ? "radio" : "checkbox"}
        disabled={disabled}
        aria-describedby={hintId}
        className={cn(kind, "mt-[0.1875rem]", kind === "switch" && "mt-0.5", tile && "focus-visible:outline-none")}
        {...props}
      />
      <div className={cn("min-w-0", disabled && "text-graphite")}>
        <label
          htmlFor={id}
          className={cn(!disabled && "cursor-pointer", (tile || kind === "switch") && "font-medium", tile && "after:absolute after:inset-0 after:content-['']")}
        >
          {label}
        </label>
        {hint ? (
          <p id={hintId} className="text-sm text-graphite">
            {hint}
          </p>
        ) : null}
      </div>
    </div>
  );
}
