import { defineConfig } from "@playwright/test";
import { baseURL } from "./env.mjs";

// One worker: there is one lab, and its state is what these tests check.
export default defineConfig({
  testDir: "tests", workers: 1, fullyParallel: false, timeout: 60_000, expect: { timeout: 15_000 },
  reporter: [["list"]], use: { baseURL, viewport: { width: 1440, height: 900 }, trace: "retain-on-failure" },
});
