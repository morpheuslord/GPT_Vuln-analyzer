import { cva, type VariantProps } from "class-variance-authority";
import { forwardRef, type ButtonHTMLAttributes } from "react";

import { cn } from "@/lib/cn";

// Three weights only: one primary action per view, quiet everyday buttons, and text links.
export const buttonVariants = cva(
  "inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-[var(--radius-control)] font-medium transition-colors duration-100 select-none disabled:cursor-not-allowed disabled:opacity-55 active:translate-y-px",
  {
    variants: {
      variant: {
        primary: "bg-pencil text-pencil-ink hover:bg-pencil/90",
        quiet: "border border-edge bg-sheet text-ink hover:bg-pencil-wash",
        ghost: "text-ink hover:bg-pencil-wash",
        link: "text-pencil underline decoration-1 underline-offset-[3px] hover:decoration-2",
      },
      size: {
        sm: "h-8 min-w-8 px-2.5 text-sm",
        md: "h-9 min-w-9 px-3.5 text-base",
        inline: "h-auto p-0 text-base",
      },
    },
    defaultVariants: { variant: "quiet", size: "md" },
  },
);

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement>, VariantProps<typeof buttonVariants> {}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { className, variant, size, type = "button", ...props },
  ref,
) {
  return <button ref={ref} type={type} className={cn(buttonVariants({ variant, size }), className)} {...props} />;
});
