import { cva, type VariantProps } from "class-variance-authority";
import { forwardRef, type ButtonHTMLAttributes } from "react";

import { cn } from "@/lib/cn";

// Three weights only: one primary action per view, quiet everyday buttons, and text links.
export const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-[var(--radius-control)] font-medium transition-[background-color,border-color,transform] duration-100 select-none disabled:cursor-not-allowed disabled:opacity-50 not-disabled:active:scale-[0.98]",
  {
    variants: {
      variant: {
        primary: "border border-primary bg-primary text-primary-ink hover:bg-primary/85 disabled:hover:bg-primary",
        quiet: "border border-edge bg-paper text-ink hover:border-ink hover:bg-wash",
        ghost: "text-ink hover:bg-wash",
        link: "text-ink underline decoration-1 underline-offset-[3px] hover:decoration-2",
      },
      size: {
        sm: "h-8 min-w-8 px-3 text-sm",
        md: "h-10 min-w-10 px-4 text-base",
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
