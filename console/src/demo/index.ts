// `cargo xtask console dev`: the console on the seed data, with no fortd.
import { createElement, StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { createSessionLifetime } from "../api/lifetime.js";
import { App } from "../shell/App.js";
import { scenarioFor, scenarioSeed } from "./scenario.js";
import { DEMO_MARKER } from "./seed.js";
import { demoTransport } from "./services.js";
import { demoWindowOpen } from "./services-approvals.js";

/** Starts the demo in `root`. */
export function startDemo(root: HTMLElement): void {
  // A side effect that keeps the marker in any build containing the demo (the dist scan's check).
  document.documentElement.dataset["fortDemo"] = DEMO_MARKER;
  demoWindowOpen();
  // The story: `?demo=payments`, or the build's VITE_DEMO_SCENARIO; the SRE demo otherwise.
  const build: unknown = import.meta.env["VITE_DEMO_SCENARIO"];
  const seed = scenarioSeed(scenarioFor(window.location.search, typeof build === "string" ? build : undefined), new Date());
  const lifetime = createSessionLifetime(seed.session.sessionGeneration);
  const strip = document.createElement("div");
  strip.className = "fort-demo-strip";
  strip.textContent = "Demo data — not connected to Fort";
  document.body.prepend(strip);
  createRoot(root).render(
    createElement(StrictMode, null, createElement(App, { transport: demoTransport(seed), session: seed.session, lifetime })),
  );
}
