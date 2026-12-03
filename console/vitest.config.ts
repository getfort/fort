import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  test: {
    environment: "jsdom",
    include: ["tests/**/*.test.{ts,tsx}"],
    setupFiles: ["tests/setup.ts"],
    css: false,
    // The CI `check` job runs these beside heavy cargo work; 5 s (the default) was too tight
    // for the first test of a file, which pays the lazy route import (SPA-603).
    testTimeout: 20_000,
  },
});
