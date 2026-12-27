import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

declare const process: { env: Record<string, string | undefined> };

export default defineConfig({
  plugins: [react()],
  server: { proxy: { "/api": process.env.API_URL ?? "http://127.0.0.1:8000" } },
  build: { assetsDir: "static", chunkSizeWarningLimit: 900 },
  test: { environment: "jsdom", include: ["tests/**/*.test.tsx"] },
});
