import { expect, it, vi } from "vitest";

import { OLD_LAUNCH_KEY } from "./views/launch/lastLaunch";

vi.mock("./app/App", () => ({ App: () => null }));

it("removes the launch an earlier version stored as soon as the UI starts", async () => {
  window.sessionStorage.setItem(OLD_LAUNCH_KEY, JSON.stringify({ tool: "jwt", target: "header.payload.signature" }));
  document.body.innerHTML = '<div id="root"></div>';
  await import("./main");
  expect(window.sessionStorage.getItem(OLD_LAUNCH_KEY)).toBeNull();
});
