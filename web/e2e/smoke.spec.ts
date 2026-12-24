import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

/*
 * One pass through the app with the keyboard, against the mocked API (`npm run dev:mock`):
 * runs list, launch a tool run, watch it finish, read a finding, then check every page
 * with axe. A second test covers a server that needs a token.
 */

const WCAG = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

async function expectAccessible(page: Page) {
  const result = await new AxeBuilder({ page }).withTags(WCAG).analyze();
  expect(result.violations.map((violation) => `${violation.id}: ${violation.help}`)).toEqual([]);
}

test("keyboard journey from the runs list to a finding", async ({ page }) => {
  await page.goto("/#/");
  await expect(page.getByRole("heading", { level: 1, name: "Runs" })).toBeVisible();
  await expect(page.getByRole("link", { name: "external-attack-surface" })).toBeVisible();

  // The skip link comes first and lands on the page content.
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("#main")).toBeFocused();

  // The command palette goes to the launcher.
  await page.keyboard.press("ControlOrMeta+k");
  const search = page.getByPlaceholder("Go to a page, a run or an action");
  await expect(search).toBeFocused();
  await search.fill("Launch");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/#\/launch$/);
  await expect(page.getByRole("heading", { level: 1, name: "Launch a run" })).toBeVisible();

  // Choose a tool and a target, then submit with Enter from the target field.
  const tool = page.getByRole("combobox", { name: "Tool" });
  await tool.focus();
  await tool.selectOption("nmap");
  const target = page.getByRole("textbox", { name: "Target" });
  await target.focus();
  await page.keyboard.type("192.0.2.10");
  await page.keyboard.press("Enter");

  // The run page follows the live stream until the run finishes.
  await expect(page).toHaveURL(/#\/runs\/r-mock\d+/);
  await expect(page.getByRole("button", { name: "Show progress" })).toBeVisible({ timeout: 15_000 });
  await expect(page.getByRole("tab", { name: /^Ledger/ })).toContainText("7");

  // Move through the ledger with j and open a finding with Enter.
  const firstRow = page.getByRole("grid", { name: "Findings" }).locator('[role="row"][data-index="0"]');
  await firstRow.focus();
  await page.keyboard.press("j");
  await expect(page.getByRole("grid", { name: "Findings" }).locator('[role="row"][data-index="1"]')).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("finding-detail")).toBeVisible();
  await expect(page).toHaveURL(/[?&]f=/);
  await expectAccessible(page);

  // The disagreement tab is one arrow key away from the focused tab.
  await page.getByRole("tab", { name: /^Ledger/ }).focus();
  await page.keyboard.press("ArrowRight");
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: /^Disagreements/ })).toHaveAttribute("aria-selected", "true");
});

const PATHS = [
  "/#/",
  "/#/launch",
  "/#/runs/r-7f3a91c2",
  "/#/runs/r-7f3a91c2?f=4be1c09a7d3e2f10",
  "/#/runs/r-7f3a91c2?tab=disagreements",
  "/#/runs/r-41d0c7aa",
  "/#/diff",
  "/#/scope",
  "/#/intel",
  "/#/settings",
];

test("every page passes axe", async ({ page }) => {
  for (const path of PATHS) {
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await page.waitForLoadState("networkidle").catch(() => undefined);
    await expectAccessible(page);
  }
});

test("both themes pass axe colour contrast on the run page", async ({ page }) => {
  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto("/#/runs/r-7f3a91c2");
    await expect(page.getByRole("tab", { name: /^Ledger/ })).toContainText("7");
    await expectAccessible(page);
  }
});

test("no page scrolls sideways, from a phone to a wide screen", async ({ page }) => {
  for (const width of [360, 768, 1024, 1440]) {
    await page.setViewportSize({ width, height: 800 });
    for (const path of PATHS) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await page.waitForLoadState("networkidle").catch(() => undefined);
      const extra = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(extra, `${path} at ${width}px`).toBeLessThanOrEqual(0);
    }
  }
});

test("the severity bar and the seal drawing filter the ledger", async ({ page }) => {
  await page.goto("/#/runs/r-7f3a91c2");
  const rows = page.getByRole("grid", { name: "Findings" }).locator('[role="row"][data-index]');
  await expect(rows).toHaveCount(7);
  const high = page.getByRole("group", { name: "Findings by severity" }).getByRole("button", { name: /^High/ });
  await high.click();
  await expect(rows).toHaveCount(3);
  await expect(page.getByRole("combobox", { name: "Severity" })).toHaveValue("high");
  await high.click();
  await expect(rows).toHaveCount(7);
  await page.getByRole("region", { name: "What the seals mean" }).getByRole("button", { name: /^Both agree/ }).click();
  await expect(rows).toHaveCount(2);
});

test("with motion on, every animation ends with the whole page in view", async ({ browser, baseURL }) => {
  const context = await browser.newContext({ baseURL, reducedMotion: "no-preference" });
  const page = await context.newPage();
  await page.goto("/#/runs/r-7f3a91c2?f=4be1c09a7d3e2f10");
  await expect(page.getByTestId("finding-detail")).toBeVisible();
  // Longer than the longest animation; afterwards nothing may be left moved, squeezed or faded.
  await page.waitForTimeout(1500);
  const left = await page.evaluate(() =>
    Array.from(document.querySelectorAll<HTMLElement>("main [style]"))
      .filter((node) => !node.closest('[role="grid"]') && !node.closest('[role="progressbar"]'))
      .filter((node) => {
        const style = getComputedStyle(node);
        return Number(style.opacity) < 1 || !["none", "matrix(1, 0, 0, 1, 0, 0)"].includes(style.transform);
      })
      .map((node) => node.outerHTML.slice(0, 120)),
  );
  expect(left).toEqual([]);
  await context.close();
});

test("a server that needs a token says so and works once it is given", async ({ page }) => {
  await page.goto("/?mock=auth#/");
  await expect(page.getByText("This server needs an API token.").first()).toBeVisible();

  await page.getByRole("link", { name: "Settings" }).first().click();
  await expect(page.getByRole("heading", { level: 1, name: "Settings" })).toBeVisible();
  await page.getByLabel("Token", { exact: true }).fill("demo-token");
  await page.keyboard.press("Enter");
  await expect(page.getByText("A token is set for this tab.", { exact: false })).toBeVisible();

  await page.goto("/?mock=auth#/");
  await expect(page.getByRole("link", { name: "external-attack-surface" })).toBeVisible();
  // The token lives in this tab's sessionStorage only.
  const stored = await page.evaluate(() => [window.sessionStorage.getItem("gva.token"), window.localStorage.getItem("gva.token")]);
  expect(stored).toEqual(["demo-token", null]);
});
