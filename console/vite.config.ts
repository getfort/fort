import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// design/17 §2.5, §3.8: output in console/dist with content-hashed assets, no inline scripts or
// styles (the CSP is script-src 'self'; style-src 'self'), no source maps, nothing from another origin.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    assetsDir: "assets",
    assetsInlineLimit: 0,
    cssCodeSplit: false,
    modulePreload: { polyfill: false },
    sourcemap: false,
  },
});
