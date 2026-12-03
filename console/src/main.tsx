import "./design/tokens.css";
import "./design/base.css";
import "./design/components.css";
import "./shell/shell.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { SessionGate } from "./shell/SessionGate.js";

const root = document.getElementById("root");
if (root !== null) {
  // In a production build MODE is the constant "production", so the demo chunk is dropped;
  // the dist scan fails if its marker ever appears (CON-005, xtask console check).
  if (import.meta.env.MODE === "demo") {
    void import("./demo/index.js").then((demo) => {
      demo.startDemo(root);
    });
  } else {
    createRoot(root).render(
      <StrictMode>
        <SessionGate />
      </StrictMode>,
    );
  }
}
