import { describe, expect, it } from "vitest";

import type { ReportCoverage } from "@/api/contract";

import { CoverageText } from "./coverage";

function report(coverage: ReportCoverage["coverage"], subject = "s3://logs/"): ReportCoverage {
  return { tool: "ingest", subject, coverage };
}

describe("CoverageText", () => {
  it("uses the summary when there is one", () => {
    const text = new CoverageText(report({ summary: "Read 50 S3 objects (12.3 MB)" }));
    expect(text.summary()).toBe("Read 50 S3 objects (12.3 MB)");
    expect(text.noFindings()).toBe("No findings in ingest on s3://logs/: Read 50 S3 objects (12.3 MB)");
    expect(text.extraReason()).toBeNull();
    expect(text.isDryRun()).toBe(false);
  });

  it("falls back to why nothing was analysed, then to the tool and subject", () => {
    expect(new CoverageText(report({ empty_reason: "bucket was empty" })).summary()).toBe("nothing was analysed: bucket was empty");
    expect(new CoverageText(report({}, "")).summary()).toBe("ingest");
  });

  it("keeps a reason that the summary does not say and spots a dry run", () => {
    const text = new CoverageText(report({ summary: "Listed 4 objects", empty_reason: "all skipped", stored: false }));
    expect(text.extraReason()).toBe("all skipped");
    expect(text.isDryRun()).toBe(true);
  });
});
