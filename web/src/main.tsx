import "./styles/app.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./app/App";
import { forgetOldLaunch } from "./views/launch/lastLaunch";

async function start(): Promise<void> {
  forgetOldLaunch();
  // `npm run dev:mock` answers every API call from fixtures; real builds never load this.
  if (import.meta.env.MODE === "mock") {
    const { startMockApi } = await import("./mocks/browser");
    await startMockApi();
  }
  const container = document.getElementById("root");
  if (!container) throw new Error("The page has no #root element.");
  createRoot(container).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}

void start();
