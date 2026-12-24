import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LoginView } from "@/components/views/login-view";
import { setStoredSession } from "@/lib/auth";
import { AppProviders } from "@/lib/providers";
import { createAppAegisClient } from "@/lib/api";
import {
  createEnrollmentTokenSchema,
  createPolicySchema,
  createRemediationSchema,
} from "@/lib/schemas";

const pushMock = vi.fn();
const replaceMock = vi.fn();

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: pushMock,
    replace: replaceMock,
  }),
  usePathname: () => "/login",
}));

describe("Zod validation schemas", () => {
  it("enforces safe remediation target_ref matching backend regex", () => {
    expect(
      createRemediationSchema.safeParse({
        agent_id: "00000000-0000-0000-0000-000000000001",
        kind: "builtin_fixer",
        target_ref: "sysctl.net_ipv4_ip_forward_disable",
        dry_run: true,
      }).success,
    ).toBe(true);

    for (const badRef of ["-flag", "../etc/passwd", "foo;rm -rf /", "has space", ""]) {
      expect(
        createRemediationSchema.safeParse({
          agent_id: "00000000-0000-0000-0000-000000000001",
          kind: "builtin_fixer",
          target_ref: badRef,
          dry_run: true,
        }).success,
      ).toBe(false);
    }
  });

  it("validates policy SHA-256 and enrollment token bounds", () => {
    expect(
      createPolicySchema.safeParse({
        name: "CIS",
        engine: "openscap",
        target_type: "host",
        profile_id: "cis_l1",
        content_ref: "/usr/share/scap/ssg.xml",
        content_sha256: "not-a-sha",
        is_enabled: true,
      }).success,
    ).toBe(false);

    expect(
      createEnrollmentTokenSchema.safeParse({
        label: "edge-nodes",
        max_uses: 0,
        expires_in_hours: 24,
      }).success,
    ).toBe(false);
  });
});

describe("LoginView form validation and submission", () => {
  beforeEach(() => {
    setStoredSession(null);
    pushMock.mockReset();
    replaceMock.mockReset();
  });

  afterEach(() => {
    setStoredSession(null);
    vi.restoreAllMocks();
  });

  it("shows accessible validation errors on invalid login submit", async () => {
    const user = userEvent.setup();
    const client = createAppAegisClient();

    render(
      <AppProviders client={client}>
        <LoginView />
      </AppProviders>,
    );

    await user.click(screen.getByRole("button", { name: "Sign in" }));

    const alerts = await screen.findAllByRole("alert");
    expect(alerts.length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("Enter a valid email address")).toBeInTheDocument();
    expect(screen.getByText("Password is required")).toBeInTheDocument();
  });

  it("submits valid credentials via @aegis/api-client and redirects", async () => {
    const user = userEvent.setup();
    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : input.toString();
      if (url.endsWith("/api/v1/auth/login")) {
        return new Response(
          JSON.stringify({
            access_token: "jwt-123",
            refresh_token: "refresh-1234567890123456",
            token_type: "Bearer",
            expires_in_secs: 900,
            user_id: "00000000-0000-0000-0000-000000000001",
            org_id: "00000000-0000-0000-0000-000000000002",
            role: "owner",
            host_groups: [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404 });
    }) as unknown as typeof globalThis.fetch;

    const client = createAppAegisClient(mockFetch);

    render(
      <AppProviders client={client}>
        <LoginView />
      </AppProviders>,
    );

    await user.type(screen.getByLabelText(/Email/i), "owner@aegis.local");
    await user.type(screen.getByLabelText(/Password/i), "CorrectHorseBatteryStaple!");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    await waitFor(() => {
      expect(pushMock).toHaveBeenCalledWith("/");
    });
  });
});
