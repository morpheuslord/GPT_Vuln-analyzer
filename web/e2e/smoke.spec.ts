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

test("every page passes axe", async ({ page }) => {
  for (const path of ["/#/", "/#/launch", "/#/runs/r-7f3a91c2", "/#/diff", "/#/scope", "/#/intel", "/#/settings"]) {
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
