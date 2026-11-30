import { defineConfig, devices } from "@playwright/test";
import { siblingDatabaseUrl } from "./tests/db-url";

const PORT = 3250;
const DATABASE_URL = siblingDatabaseUrl("E2E_DATABASE_URL", "_e2e");

export default defineConfig({
  testDir: "tests/e2e",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 90_000,
  expect: { timeout: 15_000 },
  reporter: [["list"]],
  globalSetup: "./tests/e2e/global-setup.ts",
  use: { baseURL: `http://localhost:${PORT}`, trace: "retain-on-failure", screenshot: "only-on-failure" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    // A production build. Migrations run first because the server starts before globalSetup.
    command: `npx prisma migrate deploy && npx next build && npx next start -p ${PORT}`,
    url: `http://localhost:${PORT}`,
    timeout: 300_000,
    reuseExistingServer: false,
    env: { DATABASE_URL, APP_URL: `http://localhost:${PORT}`, CRON_SECRET: "e2e-cron-secret-0123456789abcdef0123", SMTP_URL: "" },
  },
});
