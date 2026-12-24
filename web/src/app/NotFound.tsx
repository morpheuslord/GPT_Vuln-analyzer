import { PageHeader } from "@/components/PageHeader";
import { linkClass } from "@/components/ui/link";

export function NotFound() {
  return (
    <PageHeader
      title="No page here"
      lede={
        <>
          The address does not match a page of this app. Go back to{" "}
          <a href="#/" className={linkClass}>
            Runs
          </a>
          .
        </>
      }
    />
  );
}
