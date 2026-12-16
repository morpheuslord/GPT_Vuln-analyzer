import { PageHeader } from "@/components/PageHeader";

export function NotFound() {
  return (
    <PageHeader
      title="No page here"
      lede={
        <>
          The address does not match a page of this app. Go back to{" "}
          <a href="#/" className="text-pencil underline underline-offset-[3px]">
            Runs
          </a>
          .
        </>
      }
    />
  );
}
