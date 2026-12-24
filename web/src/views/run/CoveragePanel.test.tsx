import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import type { ReportCoverage } from "@/api/contract";

import { CoveragePanel } from "./CoveragePanel";

const REPORTS: ReportCoverage[] = [
  {
    tool: "logs",
    subject: "/var/log/nginx",
    coverage: {
      summary: "Read 3 files (2.1 kB): 40 access log records",
      items: [{ label: "files read", value: "3 of 3" }],
      sample: ["GET /index.html 200", "GET /admin 403"],
      stored: true,
    },
  },
  {
    tool: "dns",
    subject: "example.com",
    fallback: true,
    coverage: { summary: "", items: [], sample: [], empty_reason: "the tool reported no facts" },
  },
];

describe("CoveragePanel", () => {
  it("renders nothing without coverage", () => {
    const { container } = render(<CoveragePanel coverage={[]} noFindings />);
    expect(container).toBeEmptyDOMElement();
  });

  it("lists each report with its counts and sample lines", () => {
    render(<CoveragePanel coverage={REPORTS} noFindings={false} />);
    const reports = screen.getAllByTestId("coverage-report");
    expect(reports).toHaveLength(2);
    expect(within(reports[0]!).getByText("Read 3 files (2.1 kB): 40 access log records")).toBeInTheDocument();
    expect(within(reports[0]!).getByText("files read").closest("dt")?.nextElementSibling).toHaveTextContent("3 of 3");
    expect(within(reports[0]!).getByText(/GET \/admin 403/).tagName).toBe("PRE");
    expect(within(reports[1]!).getByText("nothing was analysed: the tool reported no facts")).toBeInTheDocument();
    expect(screen.queryByText(/Dry run/)).toBeNull();
  });

  it("opens each report with no findings when the run found nothing", () => {
    render(<CoveragePanel coverage={REPORTS} noFindings />);
    expect(screen.getByText("No findings in logs on /var/log/nginx: Read 3 files (2.1 kB): 40 access log records")).toBeInTheDocument();
    expect(screen.getByText("No findings in dns on example.com: nothing was analysed: the tool reported no facts")).toBeInTheDocument();
  });

  it("marks a dry run and keeps a reason the summary does not give", () => {
    const dry: ReportCoverage = {
      tool: "ingest",
      subject: "s3://b/",
      coverage: { summary: "Listed 4 objects", empty_reason: "all objects were older than --since", stored: false },
    };
    render(<CoveragePanel coverage={[dry]} noFindings={false} />);
    expect(screen.getByText("Dry run: nothing was stored")).toBeInTheDocument();
    expect(screen.getByText("all objects were older than --since")).toBeInTheDocument();
  });
});
