import { ApiError } from "@/api/errors";
import { useHealth } from "@/api/queries";
import { cn } from "@/lib/cn";

/** Says in words whether the server answers; the dot only repeats it. */
export function ConnectionStatus() {
  const health = useHealth();
  let word = "Checking";
  let tone = "bg-graphite";
  if (health.data && health.data.auth_required && !Array.isArray(health.data.providers_usable)) {
    // The server answers anonymous callers with only its status, version and auth_required.
    word = "Token needed";
    tone = "bg-sev-medium";
  } else if (health.data) {
    word = health.data.status === "ok" ? "Connected" : "Connected, needs attention";
    tone = health.data.status === "ok" ? "bg-pencil" : "bg-sev-medium";
  } else if (health.error) {
    const auth = health.error instanceof ApiError && health.error.isAuth();
    word = auth ? "Token needed" : "Server not reachable";
    tone = "bg-sev-critical";
  }
  return (
    <a href="#/settings" className="inline-flex h-8 items-center gap-2 rounded-[var(--radius-control)] px-2 text-sm text-graphite hover:text-ink">
      <span aria-hidden="true" className={cn("size-2 rounded-full", tone)} />
      <span>{word}</span>
      <span className="sr-only">. Open settings</span>
    </a>
  );
}
