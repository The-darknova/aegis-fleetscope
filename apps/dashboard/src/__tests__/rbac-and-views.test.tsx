import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AdminView } from "@/components/views/admin-view";
import { FindingsView } from "@/components/views/findings-view";
import { OverviewView } from "@/components/views/overview-view";
import { RemediationsView } from "@/components/views/remediations-view";
import { createAppAegisClient } from "@/lib/api";
import { setStoredSession } from "@/lib/auth";
import { AppProviders } from "@/lib/providers";

const pushMock = vi.fn();
const replaceMock = vi.fn();

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: pushMock,
    replace: replaceMock,
  }),
  usePathname: () => "/",
}));

const USER_A = "00000000-0000-0000-0000-000000000001";
const USER_B = "00000000-0000-0000-0000-000000000099";
const ORG_ID = "00000000-0000-0000-0000-000000000002";
const AGENT_ID = "00000000-0000-0000-0000-000000000003";

function buildApiMockFetch(role: string) {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url =
      typeof input === "string"
        ? input
        : input instanceof Request
          ? input.url
          : input.toString();

    const json = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json" },
      });

    if (url.includes("/api/v1/auth/me")) {
      return json({
        user_id: USER_A,
        email: `${role}@aegis.local`,
        display_name: role,
        org_id: ORG_ID,
        role,
        host_groups: [],
      });
    }
    if (url.includes("/api/v1/orgs/current")) {
      return json({
        id: ORG_ID,
        slug: "default-org",
        name: "Default Org",
        require_two_person_remediation: true,
        oidc_configured: false,
        created_at: "2026-01-01T00:00:00Z",
        updated_at: "2026-01-01T00:00:00Z",
      });
    }
    if (url.includes("/api/v1/agents")) {
      return json({
        items: [
          {
            id: AGENT_ID,
            org_id: ORG_ID,
            host_group_id: null,
            hostname: "web-01.prod",
            kind: "host",
            os_name: "Ubuntu",
            os_version: "24.04",
            kernel_version: "6.8.0",
            arch: "x86_64",
            agent_version: "0.1.0",
            capabilities: ["openscap", "trivy"],
            status: "online",
            last_seen_at: "2026-12-24T00:00:00Z",
            compliance_score: 92.5,
            vuln_critical_count: 1,
            vuln_high_count: 3,
            created_at: "2026-01-01T00:00:00Z",
            updated_at: "2026-12-24T00:00:00Z",
          },
        ],
        total: 1,
        limit: 100,
        offset: 0,
      });
    }
    if (url.includes("/api/v1/policies")) {
      return json({ items: [] });
    }
    if (url.includes("/api/v1/scans")) {
      return json({ items: [], total: 0, limit: 8, offset: 0 });
    }
    if (url.includes("/api/v1/compliance/history")) {
      return json({ items: [] });
    }
    if (url.includes("/api/v1/findings/compliance")) {
      return json({
        items: [
          {
            id: "00000000-0000-0000-0000-000000000011",
            scan_result_id: "00000000-0000-0000-0000-000000000012",
            scanned_at: "2026-12-24T00:00:00Z",
            agent_id: AGENT_ID,
            policy_id: "00000000-0000-0000-0000-000000000013",
            rule_id: "xccdf_org.ssg_rule_sysctl_net_ipv4_ip_forward",
            title: "Disable IPv4 IP forwarding",
            severity: "high",
            result: "fail",
            drift_state: "regressed",
            remediation_available: true,
            fixer_id: "sysctl.net_ipv4_ip_forward_disable",
          },
        ],
        total: 1,
        limit: 50,
        offset: 0,
      });
    }
    if (url.includes("/api/v1/findings/vulnerabilities")) {
      return json({ items: [], total: 0, limit: 50, offset: 0 });
    }
    if (url.includes("/api/v1/remediations")) {
      return json({
        items: [
          {
            id: "00000000-0000-0000-0000-000000000021",
            org_id: ORG_ID,
            agent_id: AGENT_ID,
            host_group_id: null,
            kind: "builtin_fixer",
            target_ref: "sysctl.net_ipv4_ip_forward_disable",
            dry_run: true,
            status: "pending_approval",
            requested_by: USER_A,
            approved_by: null,
            approved_at: null,
            rejection_reason: null,
            signing_key_id: null,
            nonce: "00000000-0000-0000-0000-000000000031",
            expires_at: "2026-12-25T00:00:00Z",
            created_at: "2026-12-24T00:00:00Z",
            executions: [],
          },
          {
            id: "00000000-0000-0000-0000-000000000022",
            org_id: ORG_ID,
            agent_id: AGENT_ID,
            host_group_id: null,
            kind: "builtin_fixer",
            target_ref: "sshd.permit_root_login_no",
            dry_run: false,
            status: "pending_approval",
            requested_by: USER_B,
            approved_by: null,
            approved_at: null,
            rejection_reason: null,
            signing_key_id: null,
            nonce: "00000000-0000-0000-0000-000000000032",
            expires_at: "2026-12-25T00:00:00Z",
            created_at: "2026-12-24T00:00:00Z",
            executions: [],
          },
        ],
        total: 2,
        limit: 50,
        offset: 0,
      });
    }
    if (url.includes("/api/v1/events/stream")) {
      return new Response("", { status: 200 });
    }
    return json({});
  }) as unknown as typeof globalThis.fetch;
}

function seedSession(role: string) {
  setStoredSession({
    access_token: "test-jwt",
    refresh_token: "test-refresh-token-12345",
    token_type: "Bearer",
    expires_in_secs: 900,
    user_id: USER_A,
    org_id: ORG_ID,
    role,
    host_groups: [],
  });
}

describe("RBAC UI gating and key interactive views", () => {
  beforeEach(() => {
    setStoredSession(null);
    vi.stubGlobal("matchMedia", () => ({
      matches: false,
      addEventListener: () => {},
      removeEventListener: () => {},
    }));
  });

  afterEach(() => {
    setStoredSession(null);
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("hides Trigger Scan for auditor on OverviewView", async () => {
    seedSession("auditor");
    const client = createAppAegisClient(buildApiMockFetch("auditor"));

    render(
      <AppProviders client={client}>
        <OverviewView />
      </AppProviders>,
    );

    await waitFor(() => {
      expect(screen.getByText("92.5%")).toBeInTheDocument();
    });

    expect(
      screen.queryByRole("button", { name: /Trigger Scan/i }),
    ).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Admin & Audit/i })).toBeInTheDocument();
  });

  it("blocks operator from AdminView and hides Admin & Audit navigation link", async () => {
    seedSession("operator");
    const client = createAppAegisClient(buildApiMockFetch("operator"));

    render(
      <AppProviders client={client}>
        <AdminView />
      </AppProviders>,
    );

    await waitFor(() => {
      expect(screen.getByText("Access Restricted (403)")).toBeInTheDocument();
    });
    expect(
      screen.queryByRole("link", { name: /Admin & Audit/i }),
    ).not.toBeInTheDocument();
  });

  it("enforces two-person self-approval lock for admin on RemediationsView", async () => {
    seedSession("admin");
    const client = createAppAegisClient(buildApiMockFetch("admin"));

    render(
      <AppProviders client={client}>
        <RemediationsView />
      </AppProviders>,
    );

    await waitFor(() => {
      expect(
        screen.getByText("sysctl.net_ipv4_ip_forward_disable"),
      ).toBeInTheDocument();
    });

    const lockButton = screen.getByRole("button", { name: "2-Person Lock" });
    expect(lockButton).toBeDisabled();

    const approveButton = screen.getByRole("button", { name: "Approve" });
    expect(approveButton).toBeEnabled();
  });

  it("allows operator to open prefilled remediation dialog from a failed compliance finding", async () => {
    seedSession("operator");
    const user = userEvent.setup();
    const client = createAppAegisClient(buildApiMockFetch("operator"));

    render(
      <AppProviders client={client}>
        <FindingsView />
      </AppProviders>,
    );

    await waitFor(() => {
      expect(
        screen.getByText("Disable IPv4 IP forwarding"),
      ).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: "Remediate" }));

    expect(
      await screen.findByRole("heading", { name: "Request Remediation" }),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("Target Reference")).toHaveValue(
      "sysctl.net_ipv4_ip_forward_disable",
    );
  });
});
