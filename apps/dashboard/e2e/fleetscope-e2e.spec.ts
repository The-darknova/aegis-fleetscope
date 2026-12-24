import fs from "node:fs";
import path from "node:path";
import { expect, test, type Page } from "@playwright/test";

const SCREENSHOT_DIR =
  process.env.E2E_SCREENSHOT_DIR ??
  "/home/sandbox/shared/aegis-e2e-artifacts/screenshots";
const XCCDF_PATH =
  process.env.AEGIS_E2E_XCCDF_PATH ?? "/tmp/aegis-e2e/scap/min.xccdf.xml";
const TRIVY_TARGET =
  process.env.AEGIS_E2E_TRIVY_TARGET ?? "/tmp/aegis-e2e/trivy-target";
const AGENT_HOSTNAME =
  process.env.AEGIS_E2E_AGENT_HOSTNAME ?? "e2e-linux-host-01";
const OIDC_ISSUER =
  process.env.AEGIS_E2E_OIDC_ISSUER ?? "http://172.24.0.1:8089/default";
const BASE_URL = process.env.E2E_BASE_URL ?? "https://172.24.0.1:8443";

const OWNER_EMAIL = "owner@aegis.local";
const OWNER_PASS = "AegisDev!2026";
const OPERATOR_EMAIL = "operator@aegis.local";
const AUDITOR_EMAIL = "auditor@aegis.local";
const ADMIN2_EMAIL = "admin2@aegis.local";
const MEMBER_PASS = "AegisE2E!2026Pass";

async function saveScreenshot(page: Page, filename: string): Promise<void> {
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  await page.screenshot({
    path: path.join(SCREENSHOT_DIR, filename),
    fullPage: true,
  });
}

async function loginViaUi(
  page: Page,
  email: string,
  password: string,
): Promise<void> {
  await page.goto("/login");
  await page.locator("#login-email").fill(email);
  await page.locator("#login-password").fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.waitForURL((url) => url.pathname === "/");
  await expect(
    page.getByRole("heading", { name: "Fleet Overview" }),
  ).toBeVisible();
}

async function logoutViaUi(page: Page): Promise<void> {
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.waitForURL((url) => url.pathname === "/login");
}

async function getStoredAccessToken(page: Page): Promise<string> {
  const token = await page.evaluate(() => {
    const raw = window.localStorage.getItem("aegis.session.v1");
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { access_token?: string };
    return parsed.access_token ?? null;
  });
  if (!token) {
    throw new Error("missing stored session access_token in localStorage");
  }
  return token;
}

async function apiFetchWithSession(
  page: Page,
  method: string,
  apiPath: string,
  body?: Record<string, unknown>,
): Promise<{ status: number; data: unknown }> {
  const token = await getStoredAccessToken(page);
  return page.evaluate(
    async ({ tok, m, p, b }) => {
      const resp = await fetch(p, {
        method: m,
        headers: {
          Authorization: `Bearer ${tok}`,
          ...(b ? { "Content-Type": "application/json" } : {}),
        },
        body: b ? JSON.stringify(b) : undefined,
      });
      const text = await resp.text();
      let data: unknown = null;
      try {
        data = text ? (JSON.parse(text) as unknown) : null;
      } catch {
        data = text;
      }
      return { status: resp.status, data };
    },
    { tok: token, m: method, p: apiPath, b: body },
  );
}

async function inviteMemberViaUi(
  page: Page,
  email: string,
  displayName: string,
  role: "auditor" | "operator" | "admin",
  password: string,
): Promise<void> {
  await page.getByRole("button", { name: "Invite Member" }).click();
  await page.locator("#inv-email").fill(email);
  await page.locator("#inv-name").fill(displayName);
  await page.locator("#inv-role").click();
  await page.getByRole("option", { name: role, exact: true }).click();
  await page.locator("#inv-pass").fill(password);
  await page.getByRole("button", { name: "Invite", exact: true }).click();
  await expect(page.getByText(`Added ${email} as ${role}.`)).toBeVisible();
}

test.describe.serial("Aegis FleetScope E2E Workflows", () => {
  test("1. local login, agent enrollment visibility, member setup, and OIDC PKCE interactive login", async ({
    page,
  }) => {
    await page.goto("/login");
    await expect(
      page.getByRole("heading", { name: "Aegis FleetScope" }),
    ).toBeVisible();
    await saveScreenshot(page, "01-login.png");

    await loginViaUi(page, OWNER_EMAIL, OWNER_PASS);
    await expect(page.getByText("Live SSE")).toBeVisible();

    // Verify enrolled real aegis-agent appears on /inventory as online
    await page.getByRole("link", { name: "Inventory" }).click();
    await expect(
      page.getByRole("heading", { name: "Inventory & Host Groups" }),
    ).toBeVisible();
    await expect(page.getByText(AGENT_HOSTNAME)).toBeVisible();
    await expect(page.getByText("online").first()).toBeVisible();
    await saveScreenshot(page, "02-inventory.png");

    // Invite operator, auditor, and second admin for RBAC + two-person remediation E2E
    await page.getByRole("link", { name: "Admin & Audit" }).click();
    await expect(
      page.getByRole("heading", { name: "Organization Admin & Audit Logs" }),
    ).toBeVisible();

    await inviteMemberViaUi(
      page,
      OPERATOR_EMAIL,
      "E2E Operator",
      "operator",
      MEMBER_PASS,
    );
    await inviteMemberViaUi(
      page,
      AUDITOR_EMAIL,
      "E2E Auditor",
      "auditor",
      MEMBER_PASS,
    );
    await inviteMemberViaUi(
      page,
      ADMIN2_EMAIL,
      "E2E Second Admin",
      "admin",
      MEMBER_PASS,
    );

    // Enable two-person remediation approval and bind OIDC config to mock-oauth2-server
    const patchRes = await apiFetchWithSession(
      page,
      "PATCH",
      "/api/v1/orgs/current",
      {
        require_two_person_remediation: true,
        oidc_config: {
          issuer_url: OIDC_ISSUER,
          client_id: "aegis-e2e-client",
          client_secret: "aegis-e2e-secret",
          redirect_url: `${BASE_URL}/auth/oidc/callback`,
          groups_claim: "groups",
          role_map: {
            "sec-admins": "admin",
            "sec-operators": "operator",
          },
        },
      },
    );
    expect(patchRes.status).toBe(200);

    await page.reload();
    await expect(page.getByText("OIDC Configured")).toBeVisible();
    await expect(page.locator("#org-two-person")).toBeChecked();

    // Sign out and complete interactive OIDC PKCE flow against mock-oauth2-server
    await logoutViaUi(page);
    await page.locator("#oidc-org-slug").fill("aegis-dev");
    await page.getByRole("button", { name: "Sign in with OIDC SSO" }).click();

    await page.waitForURL((url) => url.origin === new URL(OIDC_ISSUER).origin);
    await page.locator('input[name="username"]').fill("oidc-admin-e2e");
    await page.locator('textarea[name="claims"]').fill(
      JSON.stringify({
        email: "oidc.admin@aegis.local",
        email_verified: true,
        name: "OIDC Admin E2E",
        groups: ["sec-admins"],
      }),
    );
    await page.locator('input[type="submit"]').click();

    await page.waitForURL((url) => url.pathname === "/");
    await expect(
      page.getByRole("heading", { name: "Fleet Overview" }),
    ).toBeVisible();
    await expect(page.getByText("oidc.admin@aegis.local")).toBeVisible();
    await logoutViaUi(page);
  });

  test("2. RBAC enforcement across operator and auditor roles", async ({
    page,
  }) => {
    // Operator role checks
    await loginViaUi(page, OPERATOR_EMAIL, MEMBER_PASS);
    await expect(
      page.getByRole("link", { name: "Admin & Audit" }),
    ).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: "Trigger Scan" }),
    ).toBeVisible();

    await page.goto("/admin");
    await expect(page.getByText("Access Restricted (403)")).toBeVisible();

    const opAuditRes = await apiFetchWithSession(
      page,
      "GET",
      "/api/v1/audit-logs",
    );
    expect(opAuditRes.status).toBe(403);
    const opMintRes = await apiFetchWithSession(
      page,
      "POST",
      "/api/v1/enrollment-tokens",
      {
        label: "op-should-fail",
        max_uses: 1,
        expires_in_hours: 1,
      },
    );
    expect(opMintRes.status).toBe(403);
    const opApproveRes = await apiFetchWithSession(
      page,
      "POST",
      "/api/v1/remediations/00000000-0000-0000-0000-000000000000/approve",
      { ttl_minutes: 15 },
    );
    expect(opApproveRes.status).toBe(403);

    await page.goto("/policies");
    await page.getByRole("tab", { name: "Enrollment Tokens" }).click();
    await expect(page.getByText("Admin Role Required")).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Mint Enrollment Token" }),
    ).toHaveCount(0);
    await logoutViaUi(page);

    // Auditor role checks
    await loginViaUi(page, AUDITOR_EMAIL, MEMBER_PASS);
    await expect(
      page.getByRole("button", { name: "Trigger Scan" }),
    ).toHaveCount(0);

    await page.goto("/remediations");
    await expect(
      page.getByRole("button", { name: "New Remediation Request" }),
    ).toHaveCount(0);

    const audScanRes = await apiFetchWithSession(
      page,
      "POST",
      "/api/v1/scans",
      {
        agent_id: "00000000-0000-0000-0000-000000000000",
        policy_id: "00000000-0000-0000-0000-000000000000",
      },
    );
    expect(audScanRes.status).toBe(403);
    const audRemRes = await apiFetchWithSession(
      page,
      "POST",
      "/api/v1/remediations",
      {
        agent_id: "00000000-0000-0000-0000-000000000000",
        kind: "builtin_fixer",
        target_ref: "aegis.dry_run_noop",
        dry_run: true,
      },
    );
    expect(audRemRes.status).toBe(403);

    await page.goto("/admin");
    await expect(
      page.getByRole("heading", { name: "Append-Only Audit Logs" }),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Invite Member" }),
    ).toHaveCount(0);
    await logoutViaUi(page);
  });

  test("3. policy creation and enrollment token mint/reveal/revoke on /policies", async ({
    page,
  }) => {
    await loginViaUi(page, OWNER_EMAIL, OWNER_PASS);
    await page.getByRole("link", { name: "Policies & Tokens" }).click();
    await expect(
      page.getByRole("heading", { name: "Policies & Enrollment Tokens" }),
    ).toBeVisible();

    // Create OpenSCAP policy
    await page.getByRole("button", { name: "New Policy" }).click();
    await page.locator("#pol-name").fill("E2E OpenSCAP Baseline");
    await page
      .locator("#pol-profile")
      .fill("xccdf_org.aegis_profile_baseline");
    await page.locator("#pol-content").fill(XCCDF_PATH);
    await page.getByRole("button", { name: "Create Policy" }).click();
    await expect(
      page.getByRole("cell", { name: "E2E OpenSCAP Baseline", exact: true }),
    ).toBeVisible();

    // Create Trivy filesystem policy
    await page.getByRole("button", { name: "New Policy" }).click();
    await page.locator("#pol-name").fill("E2E Trivy FS");
    await page.locator("#pol-engine").click();
    await page.getByRole("option", { name: "trivy" }).click();
    await page.locator("#pol-target").click();
    await page.getByRole("option", { name: "filesystem" }).click();
    await page.locator("#pol-profile").fill("default");
    await page.locator("#pol-content").fill(TRIVY_TARGET);
    await page.getByRole("button", { name: "Create Policy" }).click();
    await expect(
      page.getByRole("cell", { name: "E2E Trivy FS", exact: true }),
    ).toBeVisible();
    await saveScreenshot(page, "03-policies.png");

    // Mint enrollment token and verify one-time plaintext token reveal + revoke
    await page.getByRole("tab", { name: "Enrollment Tokens" }).click();
    await page.getByRole("button", { name: "Mint Enrollment Token" }).click();
    await page.locator("#tok-label").fill("e2e-ui-minted-token");
    await page.getByRole("button", { name: "Mint Token" }).click();

    const revealed = page.getByTestId("revealed-enrollment-token");
    await expect(revealed).toBeVisible();
    const tokenText = (await revealed.textContent())?.trim() ?? "";
    expect(tokenText.length).toBeGreaterThan(16);

    const tokenRow = page.locator("tr", { hasText: "e2e-ui-minted-token" });
    await expect(tokenRow).toBeVisible();
    await tokenRow.getByRole("button", { name: "Revoke" }).click();
    await expect(tokenRow.getByText("revoked")).toBeVisible();
  });

  test("4. trigger OpenSCAP + Trivy scans and verify live SSE updates without reload", async ({
    page,
  }) => {
    await loginViaUi(page, OWNER_EMAIL, OWNER_PASS);
    await expect(page.getByText("Live SSE")).toBeVisible();

    // Trigger OpenSCAP scan
    await page.getByRole("button", { name: "Trigger Scan" }).click();
    await page.locator("#scan-agent").click();
    await page.getByRole("option", { name: new RegExp(AGENT_HOSTNAME) }).click();
    await page.locator("#scan-policy").click();
    await page.getByRole("option", { name: /E2E OpenSCAP Baseline/ }).click();
    await page.getByRole("button", { name: "Queue Scan" }).click();

    // Live SSE updates compliance score without page reload (1 pass + 1 fail = 50.0%)
    await expect(page.getByText("50.0%").first()).toBeVisible({
      timeout: 45_000,
    });
    await expect(page.getByText("scan.completed").first()).toBeVisible();

    // Trigger Trivy scan
    await page.getByRole("button", { name: "Trigger Scan" }).click();
    await page.locator("#scan-agent").click();
    await page.getByRole("option", { name: new RegExp(AGENT_HOSTNAME) }).click();
    await page.locator("#scan-policy").click();
    await page.getByRole("option", { name: /E2E Trivy FS/ }).click();
    await page.getByRole("button", { name: "Queue Scan" }).click();

    // Wait for Trivy scan job to complete via live SSE (Critical / High KPI becomes non-zero)
    await expect(
      page.locator("section[aria-label='Key metrics']").getByText(/^0 \/ 0$/),
    ).toHaveCount(0, { timeout: 45_000 });
    await saveScreenshot(page, "04-overview.png");
  });

  test("5. findings drill-down and dry-run remediation request creation", async ({
    page,
  }) => {
    await loginViaUi(page, OWNER_EMAIL, OWNER_PASS);
    await page.getByRole("link", { name: "Findings" }).click();
    await expect(
      page.getByRole("heading", {
        name: "Compliance & Vulnerability Findings",
      }),
    ).toBeVisible();

    // Compliance drill-down on failing rule -> request dry-run oscap_rule remediation
    const failingRow = page.locator("tr", {
      hasText: "xccdf_org.aegis_rule_missing_file",
    });
    await expect(failingRow).toBeVisible();
    await failingRow.getByRole("button", { name: "Details" }).click();
    await expect(
      page.getByRole("heading", { name: "Compliance Finding Detail" }),
    ).toBeVisible();
    await saveScreenshot(page, "05-findings.png");

    await page.getByRole("button", { name: "Request Remediation" }).click();
    await expect(
      page.getByRole("heading", { name: "Request Remediation" }),
    ).toBeVisible();
    await expect(page.locator("#finding-rem-kind")).toHaveValue("oscap_rule");
    await expect(page.locator("#finding-rem-ref")).toHaveValue(
      "xccdf_org.aegis_rule_missing_file",
    );
    await expect(page.locator("#finding-rem-dry-run")).toBeChecked();
    await page.getByRole("button", { name: "Submit Request" }).click();
    await expect(page.getByText("Remediation queued")).toBeVisible();

    // Vulnerability findings drill-down (real lodash CVE from Trivy)
    await page.getByRole("tab", { name: /Vulnerabilities/ }).click();
    await page.locator("#finding-search").fill("CVE-2020-8203");
    const cveRow = page.locator("tr", { hasText: "CVE-2020-8203" });
    await expect(cveRow).toBeVisible();
    await cveRow.getByRole("button", { name: "Details" }).click();
    await expect(
      page.getByRole("dialog").getByText("lodash", { exact: true }),
    ).toBeVisible();
    await page.keyboard.press("Escape");
  });

  test("6. two-person remediation approval, live SSE execution, output inspection, and audit logs", async ({
    page,
  }) => {
    // Owner (requester) sees 2-Person Lock and cannot self-approve
    await loginViaUi(page, OWNER_EMAIL, OWNER_PASS);
    await page.getByRole("link", { name: "Remediations" }).click();
    await expect(
      page.getByRole("heading", { name: "Remediation Center" }),
    ).toBeVisible();

    const ownerRow = page.locator("tr", {
      hasText: "xccdf_org.aegis_rule_missing_file",
    });
    await expect(ownerRow).toBeVisible();
    await expect(
      ownerRow.getByRole("button", { name: "2-Person Lock" }),
    ).toBeDisabled();
    await logoutViaUi(page);

    // Second admin signs in, approves, and observes live SSE transition to succeeded
    await loginViaUi(page, ADMIN2_EMAIL, MEMBER_PASS);
    await expect(page.getByText("Live SSE")).toBeVisible();
    await page.getByRole("link", { name: "Remediations" }).click();

    const adminRow = page.locator("tr", {
      hasText: "xccdf_org.aegis_rule_missing_file",
    });
    await expect(adminRow).toBeVisible();
    await adminRow.getByRole("button", { name: "Approve" }).click();

    await expect(adminRow.getByText("succeeded")).toBeVisible({
      timeout: 30_000,
    });
    await adminRow.getByRole("button", { name: "Inspect" }).click();
    await expect(
      page.getByRole("heading", { name: "Remediation Execution Detail" }),
    ).toBeVisible();
    await expect(page.getByText("exit 0")).toBeVisible();
    await expect(page.getByText("Output SHA-256:")).toBeVisible();
    await expect(
      page.getByRole("dialog").getByText(/^[a-f0-9]{64}$/),
    ).toBeVisible();
    await expect(
      page.getByText(/would be remediated/),
    ).toBeVisible();
    await saveScreenshot(page, "06-remediations.png");
    await page.keyboard.press("Escape");

    // Verify append-only audit logs on /admin
    await page.getByRole("link", { name: "Admin & Audit" }).click();
    await expect(
      page.getByRole("heading", { name: "Organization Admin & Audit Logs" }),
    ).toBeVisible();
    await page.locator("#audit-action-filter").fill("remediation.executed");
    await expect(
      page.locator("tr", { hasText: "remediation.executed" }).first(),
    ).toBeVisible();
    await page.locator("#audit-action-filter").fill("agent.enrolled");
    await expect(
      page.locator("tr", { hasText: "agent.enrolled" }).first(),
    ).toBeVisible();
    await page.locator("#audit-action-filter").fill("");
    await expect(
      page.locator("tr", { hasText: "remediation.executed" }).first(),
    ).toBeVisible();
    await saveScreenshot(page, "07-admin.png");
  });
});
