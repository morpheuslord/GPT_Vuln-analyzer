import { setupServer } from "msw/node";

import { MockApi, type MockOptions } from "./handlers";

/** An MSW server for Vitest that answers like `gva serve`. Remember to listen and close. */
export function mockServer(options: MockOptions = {}) {
  const api = new MockApi(options);
  return { api, server: setupServer(...api.handlers()) };
}

/** The origin tests point `GvaClient` at. */
export const TEST_ORIGIN = "http://gva.test";
