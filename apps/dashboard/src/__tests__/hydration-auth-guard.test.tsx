import { act, render, waitFor } from "@testing-library/react";
import { hydrateRoot } from "react-dom/client";
import { renderToString } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AppShell } from "@/components/layout/app-shell";
import { createAppAegisClient } from "@/lib/api";
import { setStoredSession } from "@/lib/auth";
import { AppProviders } from "@/lib/providers";

const replaceMock = vi.fn();
const pushMock = vi.fn();

vi.mock("next/navigation", () => ({
  useRouter: () => ({
    push: pushMock,
    replace: replaceMock,
  }),
  usePathname: () => "/admin",
}));

function buildMockFetch() {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url =
      typeof input === "string"
        ? input
        : input instanceof Request
          ? input.url
          : input.toString();
    if (url.includes("/api/v1/auth/me")) {
      return new Response(
        JSON.stringify({
          user_id: "00000000-0000-0000-0000-000000000001",
          email: "owner@aegis.local",
          display_name: "Owner",
          org_id: "00000000-0000-0000-0000-000000000002",
          role: "owner",
          host_groups: [],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v1/events/stream")) {
      return new Response("", { status: 200 });
    }
    return new Response("{}", { status: 200 });
  }) as unknown as typeof globalThis.fetch;
}

describe("AppShell hydration auth guard", () => {
  beforeEach(() => {
    setStoredSession(null);
    replaceMock.mockReset();
    pushMock.mockReset();
  });

  afterEach(() => {
    setStoredSession(null);
    vi.restoreAllMocks();
  });

  it("does not redirect to /login during SSR hydration when localStorage holds a session", async () => {
    const client = createAppAegisClient(buildMockFetch());

    const serverHtml = renderToString(
      <AppProviders client={client}>
        <AppShell title="Admin & Audit">
          <div>Protected Admin Content</div>
        </AppShell>
      </AppProviders>,
    );

    window.localStorage.setItem(
      "aegis.session.v1",
      JSON.stringify({
        access_token: "persisted-jwt",
        refresh_token: "persisted-refresh-token-123456",
        token_type: "Bearer",
        expires_in_secs: 900,
        user_id: "00000000-0000-0000-0000-000000000001",
        org_id: "00000000-0000-0000-0000-000000000002",
        role: "owner",
        host_groups: [],
      }),
    );

    const container = document.createElement("div");
    container.innerHTML = serverHtml;
    document.body.appendChild(container);

    let root: ReturnType<typeof hydrateRoot> | null = null;
    await act(async () => {
      root = hydrateRoot(
        container,
        <AppProviders client={client}>
          <AppShell title="Admin & Audit">
            <div>Protected Admin Content</div>
          </AppShell>
        </AppProviders>,
      );
    });

    await waitFor(() => {
      expect(container.textContent).toContain("Protected Admin Content");
    });
    expect(replaceMock).not.toHaveBeenCalled();

    await act(async () => {
      root?.unmount();
    });
    container.remove();
  });

  it("redirects to /login once hydrated when no session exists", async () => {
    const client = createAppAegisClient(buildMockFetch());

    render(
      <AppProviders client={client}>
        <AppShell title="Admin & Audit">
          <div>Protected Admin Content</div>
        </AppShell>
      </AppProviders>,
    );

    await waitFor(() => {
      expect(replaceMock).toHaveBeenCalledWith("/login");
    });
  });
});
