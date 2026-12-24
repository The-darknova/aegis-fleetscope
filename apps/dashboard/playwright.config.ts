import { defineConfig } from "@playwright/test";

const spkiPin = process.env.AEGIS_SERVER_SPKI?.trim();
const hostResolverRules = process.env.AEGIS_CHROMIUM_HOST_RULES?.trim();
const launchArgs = [
  "--no-sandbox",
  "--disable-dev-shm-usage",
  "--no-first-run",
  "--disable-gpu",
  "--window-size=1280,800",
];
if (spkiPin) {
  launchArgs.push(`--ignore-certificate-errors-spki-list=${spkiPin}`);
}
if (hostResolverRules) {
  launchArgs.push(`--host-resolver-rules=${hostResolverRules}`);
}

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 120_000,
  expect: {
    timeout: 25_000,
  },
  outputDir:
    process.env.E2E_RESULTS_DIR ??
    "/home/sandbox/shared/aegis-e2e-artifacts/test-results",
  reporter: [
    ["list"],
    [
      "json",
      {
        outputFile:
          process.env.E2E_JSON_REPORT ??
          "/home/sandbox/shared/aegis-e2e-artifacts/report.json",
      },
    ],
    [
      "html",
      {
        open: "never",
        outputFolder:
          process.env.E2E_REPORT_DIR ??
          "/home/sandbox/shared/aegis-e2e-artifacts/report",
      },
    ],
  ],
  use: {
    baseURL: process.env.E2E_BASE_URL ?? "https://172.24.0.1:8443",
    ignoreHTTPSErrors: false,
    viewport: { width: 1280, height: 800 },
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    launchOptions: {
      executablePath:
        process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ??
        "/usr/local/bin/chromium",
      headless: process.env.E2E_HEADLESS === "true",
      args: launchArgs,
    },
  },
});
