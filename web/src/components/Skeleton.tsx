import { cn } from "@/lib/cn";

const WIDTHS = ["w-[26%]", "w-[22%]", "w-[24%]", "w-[18%]", "w-[21%]", "w-[23%]"];

/** Grey bars where text will be. The words that say what is loading stay outside, for everyone. */
export function Skeleton({ className }: { className?: string }) {
  return <span aria-hidden="true" className={cn("block h-3.5 rounded-[4px] bg-wash", className)} />;
}

/** Placeholder rows in the shape of the list that is on its way. */
export function SkeletonRows({ rows = 5, className }: { rows?: number; className?: string }) {
  return (
    <div aria-hidden="true" className={cn("border-t border-ink", className)}>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="flex gap-6 border-b border-rule py-4.5">
          <Skeleton className={WIDTHS[i % WIDTHS.length]} />
          <Skeleton className="w-[12%]" />
          <Skeleton className="w-[18%] max-sm:hidden" />
          <Skeleton className="w-[20%] max-sm:hidden" />
        </div>
      ))}
    </div>
  );
}
