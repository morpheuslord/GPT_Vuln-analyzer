import { ApiError } from "@/api/errors";
import { useHealth } from "@/api/queries";
import { cn } from "@/lib/cn";

/** Says in words whether the server answers; the dot only repeats it. */
export function ConnectionStatus({ labelClass, className }: { labelClass?: string; className?: string }) {
  const health = useHealth();
  let word = "Checking";
  let tone = "bg-graphite";
  if (health.data && health.data.auth_required && !Array.isArray(health.data.providers_usable)) {
    // The server answers anonymous callers with only its status, version and auth_required.
    word = "Token needed";
    tone = "bg-st-warn";
  } else if (health.data) {
    word = health.data.status === "ok" ? "Connected" : "Connected, needs attention";
    tone = health.data.status === "ok" ? "bg-st-ok" : "bg-st-warn";
  } else if (health.error) {
    const auth = health.error instanceof ApiError && health.error.isAuth();
    word = auth ? "Token needed" : "Server not reachable";
    tone = "bg-st-fail";
  }
  return (
    <a
      href="#/settings"
      title={word}
      className={cn("flex min-h-8 items-center gap-2.5 rounded-[var(--radius-control)] px-2 text-sm text-graphite hover:text-ink", className)}
    >
      <span className="inline-flex w-4.5 shrink-0 justify-center">
        <span aria-hidden="true" className={cn("size-2 rounded-full", tone)} />
      </span>
      <span className={labelClass}>{word}</span>
      <span className="sr-only">. Open settings</span>
    </a>
  );
}
