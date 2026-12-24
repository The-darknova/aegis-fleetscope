import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { OidcCallbackView } from "@/components/views/oidc-callback-view";
import { createAppAegisClient } from "@/lib/api";
import { getStoredSession, setStoredSession } from "@/lib/auth";
import { AppProviders } from "@/lib/providers";

const replaceMock = vi.fn();
let currentSearch = "";

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: vi.fn(),
    replace: replaceMock,
  }),
  useSearchParams: () => new URLSearchParams(currentSearch),
}));

describe("OidcCallbackView", () => {
  beforeEach(() => {
    setStoredSession(null);
    replaceMock.mockReset();
    currentSearch = "";
  });

  afterEach(() => {
    setStoredSession(null);
    vi.restoreAllMocks();
  });

  it("shows an error alert when code or state is missing", async () => {
    currentSearch = "code=only-code";
    const client = createAppAegisClient();

    render(
      <AppProviders client={client}>
        <OidcCallbackView />
      </AppProviders>,
    );

    expect(await screen.findByText("SSO Login Failed")).toBeInTheDocument();
    expect(
      screen.getByText(/Missing authorization code or state/i),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Return to Sign In" }),
    ).toHaveAttribute("href", "/login");
  });

  it("exchanges callback params once, stores session, and redirects to /", async () => {
    currentSearch = "code=auth-code-123&state=csrf-state-xyz";
    let callbackCalls = 0;

    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url =
        typeof input === "string"
          ? input
          : input instanceof Request
            ? input.url
            : input.toString();
      if (url.includes("/api/v1/auth/oidc/callback")) {
        callbackCalls += 1;
        return new Response(
          JSON.stringify({
            access_token: "oidc-jwt-token",
            refresh_token: "oidc-refresh-token-123456",
            token_type: "Bearer",
            expires_in_secs: 900,
            user_id: "00000000-0000-0000-0000-000000000001",
            org_id: "00000000-0000-0000-0000-000000000002",
            role: "admin",
            host_groups: [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("{}", { status: 200 });
    }) as unknown as typeof globalThis.fetch;

    const client = createAppAegisClient(mockFetch);

    render(
      <AppProviders client={client}>
        <OidcCallbackView />
      </AppProviders>,
    );

    await waitFor(() => {
      expect(replaceMock).toHaveBeenCalledWith("/");
    });

    expect(callbackCalls).toBe(1);
    expect(getStoredSession()?.access_token).toBe("oidc-jwt-token");
  });
});
