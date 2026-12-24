import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import {
  aegisQueryKeys,
  useCreateEnrollmentTokenMutation,
  useCreateRemediationMutation,
} from "@aegis/api-client";
import { createAppAegisClient } from "@/lib/api";

describe("Mutation hook query invalidation with caller onSuccess", () => {
  it("runs both invalidateQueries and caller onSuccess callback", async () => {
    const queryClient = new QueryClient();
    const invalidateSpy = vi.spyOn(queryClient, "invalidateQueries");
    const callerOnSuccess = vi.fn();

    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url =
        typeof input === "string"
          ? input
          : input instanceof Request
            ? input.url
            : input.toString();

      if (url.includes("/api/v1/enrollment-tokens")) {
        return new Response(
          JSON.stringify({
            plaintext_token: "aegis-join-123",
            token: {
              id: "00000000-0000-0000-0000-000000000010",
              org_id: "00000000-0000-0000-0000-000000000002",
              host_group_id: null,
              label: "test-token",
              max_uses: 1,
              used_count: 0,
              expires_at: "2026-12-25T00:00:00Z",
              revoked_at: null,
              created_by: "00000000-0000-0000-0000-000000000001",
              created_at: "2026-12-24T00:00:00Z",
            },
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }

      return new Response(
        JSON.stringify({
          id: "00000000-0000-0000-0000-000000000020",
          org_id: "00000000-0000-0000-0000-000000000002",
          agent_id: "00000000-0000-0000-0000-000000000003",
          host_group_id: null,
          kind: "builtin_fixer",
          target_ref: "sysctl.net_ipv4_ip_forward_disable",
          dry_run: true,
          status: "pending_approval",
          requested_by: "00000000-0000-0000-0000-000000000001",
          approved_by: null,
          approved_at: null,
          rejection_reason: null,
          signing_key_id: null,
          nonce: "00000000-0000-0000-0000-000000000030",
          expires_at: "2026-12-25T00:00:00Z",
          created_at: "2026-12-24T00:00:00Z",
          executions: [],
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    }) as unknown as typeof globalThis.fetch;

    const client = createAppAegisClient(mockFetch);

    let triggerToken!: () => void;
    let triggerRemediation!: () => void;

    function Harness() {
      const tokenMutation = useCreateEnrollmentTokenMutation(client, {
        onSuccess: (res) => callerOnSuccess("token", res.plaintext_token),
      });
      const remMutation = useCreateRemediationMutation(client, {
        onSuccess: (res) => callerOnSuccess("remediation", res.id),
      });

      triggerToken = () =>
        tokenMutation.mutate({
          label: "test-token",
          max_uses: 1,
          expires_in_hours: 24,
        });
      triggerRemediation = () =>
        remMutation.mutate({
          agent_id: "00000000-0000-0000-0000-000000000003",
          kind: "builtin_fixer",
          target_ref: "sysctl.net_ipv4_ip_forward_disable",
          dry_run: true,
        });

      return null;
    }

    render(
      <QueryClientProvider client={queryClient}>
        <Harness />
      </QueryClientProvider>,
    );

    act(() => {
      triggerToken();
      triggerRemediation();
    });

    await waitFor(() => {
      expect(callerOnSuccess).toHaveBeenCalledWith("token", "aegis-join-123");
      expect(callerOnSuccess).toHaveBeenCalledWith(
        "remediation",
        "00000000-0000-0000-0000-000000000020",
      );
    });

    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: aegisQueryKeys.enrollmentTokens,
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ["aegis", "remediations"],
    });
  });
});
