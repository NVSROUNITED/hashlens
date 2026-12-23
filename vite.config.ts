import { viteSingleFile } from "vite-plugin-singlefile";
import { defineConfig } from "vitest/config";

// The build is one self-contained HTML file: it works from a web server, from GitHub Pages, or opened from disk.
export default defineConfig({
  base: "./",
  plugins: [viteSingleFile()],
  build: { target: "es2022", chunkSizeWarningLimit: 4000, assetsInlineLimit: 1_000_000 },
  // A classic worker: browsers refuse module workers on pages opened from disk.
  worker: { format: "iife" },
  test: { server: { deps: { inline: [/crypto-api/] } }, testTimeout: 60000 },
});
