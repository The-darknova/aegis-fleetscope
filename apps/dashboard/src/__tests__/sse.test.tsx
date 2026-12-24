import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, waitFor } from "@testing-library/react";
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { aegisQueryKeys } from "@aegis/api-client";
import {
  createSseParserState,
  feedSseChunk,
  invalidateQueriesForSseEvent,
  useLiveEvents,
} from "@/lib/sse";
import { createAppAegisClient } from "@/lib/api";
import { setStoredSession } from "@/lib/auth";

function encodeSseStream(chunks: string[]): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(encoder.encode(chunk));
      }
      controller.close();
    },
  });
}

describe("SSE parser and query invalidation", () => {
  it("parses split SSE chunks and keepalive comments accurately", () => {
    const parser = createSseParserState();

    const first = feedSseChunk(
      parser,
      "id: evt-1\nevent: scan.completed\ndata: {\"org_id\":\"org-1\",",
    );
    expect(first).toHaveLength(0);

    const second = feedSseChunk(
      parser,
      "\"status\":\"completed\"}\n\n: keepalive\n\n",
    );
    expect(second).toHaveLength(2);
    expect(second[0]).toEqual({
      id: "evt-1",
      event: "scan.completed",
      data: { org_id: "org-1", status: "completed" },
      rawData: "{\"org_id\":\"org-1\",\"status\":\"completed\"}",
    });
    expect(second[1]).toEqual({
      event: "keepalive",
      data: null,
      rawData: "",
    });
  });

  it("invalidates expected TanStack Query keys for every live event type", () => {
    const queryClient = new QueryClient();
    const invalidateSpy = vi.spyOn(queryClient, "invalidateQueries");

    invalidateQueriesForSseEvent(queryClient, {
      event: "keepalive",
      data: null,
      rawData: "",
    });
    expect(invalidateSpy).not.toHaveBeenCalled();

    invalidateQueriesForSseEvent(queryClient, {
      event: "agent.enrolled",
      data: { org_id: "1" },
      rawData: "{}",
    });
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ["aegis", "agents"] });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: aegisQueryKeys.enrollmentTokens,
    });

    invalidateSpy.mockClear();
    invalidateQueriesForSseEvent(queryClient, {
      event: "scan.completed",
      data: { org_id: "1" },
      rawData: "{}",
    });
    expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ["aegis", "scans"] });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ["aegis", "compliance-history"],
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ["aegis", "compliance-findings"],
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ["aegis", "vulnerability-findings"],
    });

    invalidateSpy.mockClear();
    invalidateQueriesForSseEvent(queryClient, {
      event: "remediation.updated",
      data: { org_id: "1" },
      rawData: "{}",
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ["aegis", "remediations"],
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ["aegis", "audit-logs"],
    });
  });
});

describe("useLiveEvents and token refresh", () => {
  beforeEach(() => {
    setStoredSession(null);
  });

  afterEach(() => {
    setStoredSession(null);
    vi.restoreAllMocks();
  });

  it("refreshes bearer token on 401 SSE response and invalidates queries on streamed events", async () => {
    const queryClient = new QueryClient();
    const invalidateSpy = vi.spyOn(queryClient, "invalidateQueries");
    const authHeaders: string[] = [];

    const mockFetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      const auth = headers.get("Authorization") ?? "";
      authHeaders.push(auth);

      if (auth === "Bearer expired-token") {
        return new Response("unauthorized", { status: 401 });
      }

      return new Response(
        encodeSseStream([
          "id: e-99\nevent: remediation.updated\ndata: {\"org_id\":\"org-1\",\"status\":\"executed\"}\n\n",
        ]),
        {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        },
      );
    }) as unknown as typeof globalThis.fetch;

    const onRefreshToken = vi.fn(async () => "fresh-token");

    function Harness() {
      const live = useLiveEvents({
        enabled: true,
        accessToken: "expired-token",
        fetchImpl: mockFetch,
        onRefreshToken,
      });
      return <div data-testid="state">{live.connectionState}</div>;
    }

    render(
      <QueryClientProvider client={queryClient}>
        <Harness />
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(onRefreshToken).toHaveBeenCalledTimes(1);
      expect(authHeaders).toContain("Bearer expired-token");
      expect(authHeaders).toContain("Bearer fresh-token");
      expect(invalidateSpy).toHaveBeenCalledWith({
        queryKey: ["aegis", "remediations"],
      });
    });
  });

  it("refreshes and retries 401 REST requests transparently via @aegis/api-client", async () => {
    setStoredSession({
      access_token: "old-jwt",
      refresh_token: "refresh-token-1234567890",
      token_type: "Bearer",
      expires_in_secs: 900,
      user_id: "00000000-0000-0000-0000-000000000001",
      org_id: "00000000-0000-0000-0000-000000000002",
      role: "admin",
      host_groups: [],
    });

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof Request ? input.url : input.toString();
      if (url.endsWith("/api/v1/auth/refresh")) {
        return new Response(
          JSON.stringify({
            access_token: "new-jwt",
            refresh_token: "refresh-token-rotated",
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

      const authHeader =
        input instanceof Request
          ? input.headers.get("Authorization")
          : new Headers(init?.headers).get("Authorization");
      if (authHeader === "Bearer old-jwt") {
        return new Response(JSON.stringify({ code: "unauthorized", message: "expired" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }

      return new Response(
        JSON.stringify({
          user_id: "00000000-0000-0000-0000-000000000001",
          email: "admin@aegis.local",
          display_name: "Admin",
          org_id: "00000000-0000-0000-0000-000000000002",
          role: "admin",
          host_groups: [],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof globalThis.fetch;

    const client = createAppAegisClient(mockFetch);
    const res = await client.GET("/api/v1/auth/me");
    expect(res.data?.email).toBe("admin@aegis.local");
  });
});
