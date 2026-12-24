import { forwardRef, type InputHTMLAttributes, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";

import { cn } from "@/lib/cn";

/** Shared look for every text-like control: a 3:1 edge that turns to ink on hover, and a thicker edge for an error. */
export const controlClass =
  "w-full rounded-[var(--radius-control)] border border-edge bg-paper px-3 text-base text-ink transition-colors duration-100 placeholder:text-graphite hover:not-disabled:border-ink aria-[invalid=true]:border-st-fail aria-[invalid=true]:border-2 disabled:opacity-55";

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(function Input(
  { className, ...props },
  ref,
) {
  return <input ref={ref} className={cn(controlClass, "h-10", className)} {...props} />;
});

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(
  function Textarea({ className, ...props }, ref) {
    return <textarea ref={ref} className={cn(controlClass, "py-2 leading-relaxed", className)} {...props} />;
  },
);

/** A native select: fully keyboard and screen-reader friendly, and it injects no styles. */
export const NativeSelect = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(
  function NativeSelect({ className, ...props }, ref) {
    return <select ref={ref} className={cn(controlClass, "select h-10 pr-9", className)} {...props} />;
  },
);
