import {
  useMutation,
  useQuery,
  useQueryClient,
  type UseMutationOptions,
  type UseQueryOptions,
} from "@tanstack/react-query";
import type { AegisClient } from "./client";
import type { components, paths } from "./schema";

type AgentsQuery = paths["/api/v1/agents"]["get"]["parameters"]["query"];
type ScansQuery = paths["/api/v1/scans"]["get"]["parameters"]["query"];
type ComplianceHistoryQuery = paths["/api/v1/compliance/history"]["get"]["parameters"]["query"];
type ComplianceFindingsQuery = paths["/api/v1/findings/compliance"]["get"]["parameters"]["query"];
type VulnerabilityFindingsQuery =
  paths["/api/v1/findings/vulnerabilities"]["get"]["parameters"]["query"];
type RemediationsQuery = paths["/api/v1/remediations"]["get"]["parameters"]["query"];
type AuditLogsQuery = paths["/api/v1/audit-logs"]["get"]["parameters"]["query"];

export type AegisSchemas = components["schemas"];
type Schemas = components["schemas"];

export function unwrapApiResult<T>(result: { data?: T; error?: unknown }): T {
  if (result.error !== undefined) {
    throw result.error;
  }
  return result.data as T;
}

export const aegisQueryKeys = {
  health: ["aegis", "health"] as const,
  authMe: ["aegis", "auth", "me"] as const,
  orgCurrent: ["aegis", "org", "current"] as const,
  orgMembers: ["aegis", "org", "members"] as const,
  hostGroups: ["aegis", "host-groups"] as const,
  enrollmentTokens: ["aegis", "enrollment-tokens"] as const,
  agents: (query?: AgentsQuery) => ["aegis", "agents", query ?? {}] as const,
  agentDetail: (id: string) => ["aegis", "agents", id] as const,
  policies: ["aegis", "policies"] as const,
  scans: (query?: ScansQuery) => ["aegis", "scans", query ?? {}] as const,
  scanDetail: (id: string) => ["aegis", "scans", id] as const,
  complianceHistory: (query?: ComplianceHistoryQuery) =>
    ["aegis", "compliance-history", query ?? {}] as const,
  complianceFindings: (query?: ComplianceFindingsQuery) =>
    ["aegis", "compliance-findings", query ?? {}] as const,
  vulnerabilityFindings: (query?: VulnerabilityFindingsQuery) =>
    ["aegis", "vulnerability-findings", query ?? {}] as const,
  remediations: (query?: RemediationsQuery) =>
    ["aegis", "remediations", query ?? {}] as const,
  auditLogs: (query?: AuditLogsQuery) => ["aegis", "audit-logs", query ?? {}] as const,
};

export function useHealth(
  client: AegisClient,
  options?: Omit<UseQueryOptions<Schemas["HealthResponse"]>, "queryKey" | "queryFn">,
) {
  return useQuery({
    queryKey: aegisQueryKeys.health,
    queryFn: async () => unwrapApiResult(await client.GET("/api/v1/health")),
    ...options,
  });
}

export function useAuthMe(
  client: AegisClient,
  options?: Omit<UseQueryOptions<Schemas["AuthMeResponse"]>, "queryKey" | "queryFn">,
) {
  return useQuery({
    queryKey: aegisQueryKeys.authMe,
    queryFn: async () => unwrapApiResult(await client.GET("/api/v1/auth/me")),
    ...options,
  });
}

export function useLoginMutation(
  client: AegisClient,
  options?: UseMutationOptions<Schemas["AuthTokenResponse"], unknown, Schemas["LocalLoginRequest"]>,
) {
  return useMutation({
    mutationFn: async (body: Schemas["LocalLoginRequest"]) =>
      unwrapApiResult(await client.POST("/api/v1/auth/login", { body })),
    ...options,
  });
}

export function useLogoutMutation(
  client: AegisClient,
  options?: UseMutationOptions<void, unknown, Schemas["LogoutRequest"]>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async (body: Schemas["LogoutRequest"]) => {
      unwrapApiResult(await client.POST("/api/v1/auth/logout", { body }));
    },
    onSuccess: async (...args) => {
      queryClient.clear();
      await options?.onSuccess?.(...args);
    },
  });
}

export function useOidcStartMutation(
  client: AegisClient,
  options?: UseMutationOptions<Schemas["OidcStartResponse"], unknown, string>,
) {
  return useMutation({
    mutationFn: async (orgSlug: string) =>
      unwrapApiResult(
        await client.GET("/api/v1/auth/oidc/start", {
          params: { query: { org_slug: orgSlug } },
        }),
      ),
    ...options,
  });
}

export async function exchangeOidcCallback(
  client: AegisClient,
  params: { code: string; state: string },
): Promise<Schemas["AuthTokenResponse"]> {
  return unwrapApiResult(
    await client.GET("/api/v1/auth/oidc/callback", {
      params: { query: { code: params.code, state: params.state } },
    }),
  );
}

export function useOidcCallbackMutation(
  client: AegisClient,
  options?: UseMutationOptions<
    Schemas["AuthTokenResponse"],
    unknown,
    { code: string; state: string }
  >,
) {
  return useMutation({
    mutationFn: (params) => exchangeOidcCallback(client, params),
    ...options,
  });
}

export function useOrgCurrent(
  client: AegisClient,
  options?: Omit<UseQueryOptions<Schemas["OrganizationResponse"]>, "queryKey" | "queryFn">,
) {
  return useQuery({
    queryKey: aegisQueryKeys.orgCurrent,
    queryFn: async () => unwrapApiResult(await client.GET("/api/v1/orgs/current")),
    ...options,
  });
}

export function useUpdateOrgMutation(
  client: AegisClient,
  options?: UseMutationOptions<
    Schemas["OrganizationResponse"],
    unknown,
    Schemas["UpdateOrganizationRequest"]
  >,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async (body: Schemas["UpdateOrganizationRequest"]) =>
      unwrapApiResult(await client.PATCH("/api/v1/orgs/current", { body })),
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: aegisQueryKeys.orgCurrent });
      await options?.onSuccess?.(...args);
    },
  });
}

export function useOrgMembers(
  client: AegisClient,
  options?: Omit<UseQueryOptions<Schemas["OrgMemberListResponse"]>, "queryKey" | "queryFn">,
) {
  return useQuery({
    queryKey: aegisQueryKeys.orgMembers,
    queryFn: async () => unwrapApiResult(await client.GET("/api/v1/orgs/members")),
    ...options,
  });
}

export function useInviteMemberMutation(
  client: AegisClient,
  options?: UseMutationOptions<
    Schemas["OrgMemberResponse"],
    unknown,
    Schemas["InviteMemberRequest"]
  >,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async (body: Schemas["InviteMemberRequest"]) =>
      unwrapApiResult(await client.POST("/api/v1/orgs/members", { body })),
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: aegisQueryKeys.orgMembers });
      await options?.onSuccess?.(...args);
    },
  });
}

export function useUpdateMemberMutation(
  client: AegisClient,
  options?: UseMutationOptions<
    Schemas["OrgMemberResponse"],
    unknown,
    { id: string; body: Schemas["UpdateMemberRequest"] }
  >,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async ({ id, body }) =>
      unwrapApiResult(
        await client.PATCH("/api/v1/orgs/members/{id}", {
          params: { path: { id } },
          body,
        }),
      ),
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: aegisQueryKeys.orgMembers });
      await options?.onSuccess?.(...args);
    },
  });
}

export function useHostGroups(
  client: AegisClient,
  options?: Omit<UseQueryOptions<Schemas["HostGroupListResponse"]>, "queryKey" | "queryFn">,
) {
  return useQuery({
    queryKey: aegisQueryKeys.hostGroups,
    queryFn: async () => unwrapApiResult(await client.GET("/api/v1/host-groups")),
    ...options,
  });
}

export function useCreateHostGroupMutation(
  client: AegisClient,
  options?: UseMutationOptions<
    Schemas["HostGroupResponse"],
    unknown,
    Schemas["CreateHostGroupRequest"]
  >,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async (body: Schemas["CreateHostGroupRequest"]) =>
      unwrapApiResult(await client.POST("/api/v1/host-groups", { body })),
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: aegisQueryKeys.hostGroups });
      await options?.onSuccess?.(...args);
    },
  });
}

export function useDeleteHostGroupMutation(
  client: AegisClient,
  options?: UseMutationOptions<void, unknown, string>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async (id: string) => {
      unwrapApiResult(
        await client.DELETE("/api/v1/host-groups/{id}", { params: { path: { id } } }),
      );
    },
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: aegisQueryKeys.hostGroups });
      await options?.onSuccess?.(...args);
    },
  });
}

export function useEnrollmentTokens(
  client: AegisClient,
  options?: Omit<UseQueryOptions<Schemas["EnrollmentTokenListResponse"]>, "queryKey" | "queryFn">,
) {
  return useQuery({
    queryKey: aegisQueryKeys.enrollmentTokens,
    queryFn: async () => unwrapApiResult(await client.GET("/api/v1/enrollment-tokens")),
    ...options,
  });
}

export function useCreateEnrollmentTokenMutation(
  client: AegisClient,
  options?: UseMutationOptions<
    Schemas["CreatedEnrollmentTokenResponse"],
    unknown,
    Schemas["CreateEnrollmentTokenRequest"]
  >,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async (body: Schemas["CreateEnrollmentTokenRequest"]) =>
      unwrapApiResult(await client.POST("/api/v1/enrollment-tokens", { body })),
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: aegisQueryKeys.enrollmentTokens });
      await options?.onSuccess?.(...args);
    },
  });
}

export function useRevokeEnrollmentTokenMutation(
  client: AegisClient,
  options?: UseMutationOptions<void, unknown, string>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async (id: string) => {
      unwrapApiResult(
        await client.DELETE("/api/v1/enrollment-tokens/{id}", {
          params: { path: { id } },
        }),
      );
    },
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: aegisQueryKeys.enrollmentTokens });
      await options?.onSuccess?.(...args);
    },
  });
}

export function useAgents(
  client: AegisClient,
  query?: AgentsQuery,
  options?: Omit<UseQueryOptions<Schemas["PaginatedAgentsResponse"]>, "queryKey" | "queryFn">,
) {
  return useQuery({
    queryKey: aegisQueryKeys.agents(query),
    queryFn: async () =>
      unwrapApiResult(await client.GET("/api/v1/agents", { params: { query } })),
    ...options,
  });
}

export function useAgentDetail(
  client: AegisClient,
  id: string,
  options?: Omit<UseQueryOptions<Schemas["AgentDetailResponse"]>, "queryKey" | "queryFn">,
) {
  return useQuery({
    queryKey: aegisQueryKeys.agentDetail(id),
    queryFn: async () =>
      unwrapApiResult(
        await client.GET("/api/v1/agents/{id}", { params: { path: { id } } }),
      ),
    enabled: Boolean(id),
    ...options,
  });
}

export function useReassignAgentHostGroupMutation(
  client: AegisClient,
  options?: UseMutationOptions<
    Schemas["AgentSummaryResponse"],
    unknown,
    { id: string; body: Schemas["ReassignHostGroupRequest"] }
  >,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async ({ id, body }) =>
      unwrapApiResult(
        await client.PATCH("/api/v1/agents/{id}", {
          params: { path: { id } },
          body,
        }),
      ),
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: ["aegis", "agents"] });
      await options?.onSuccess?.(...args);
    },
  });
}

export function useRevokeAgentMutation(
  client: AegisClient,
  options?: UseMutationOptions<
    void,
    unknown,
    { id: string; body: Schemas["RevokeAgentRequest"] }
  >,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async ({ id, body }) => {
      unwrapApiResult(
        await client.POST("/api/v1/agents/{id}/revoke", {
          params: { path: { id } },
          body,
        }),
      );
    },
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: ["aegis", "agents"] });
      await options?.onSuccess?.(...args);
    },
  });
}

export function usePolicies(
  client: AegisClient,
  options?: Omit<UseQueryOptions<Schemas["PolicyListResponse"]>, "queryKey" | "queryFn">,
) {
  return useQuery({
    queryKey: aegisQueryKeys.policies,
    queryFn: async () => unwrapApiResult(await client.GET("/api/v1/policies")),
    ...options,
  });
}

export function useCreatePolicyMutation(
  client: AegisClient,
  options?: UseMutationOptions<Schemas["PolicyResponse"], unknown, Schemas["CreatePolicyRequest"]>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async (body: Schemas["CreatePolicyRequest"]) =>
      unwrapApiResult(await client.POST("/api/v1/policies", { body })),
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: aegisQueryKeys.policies });
      await options?.onSuccess?.(...args);
    },
  });
}

export function useUpdatePolicyMutation(
  client: AegisClient,
  options?: UseMutationOptions<
    Schemas["PolicyResponse"],
    unknown,
    { id: string; body: Schemas["UpdatePolicyRequest"] }
  >,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async ({ id, body }) =>
      unwrapApiResult(
        await client.PATCH("/api/v1/policies/{id}", {
          params: { path: { id } },
          body,
        }),
      ),
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: aegisQueryKeys.policies });
      await options?.onSuccess?.(...args);
    },
  });
}

export function useDeletePolicyMutation(
  client: AegisClient,
  options?: UseMutationOptions<void, unknown, string>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async (id: string) => {
      unwrapApiResult(
        await client.DELETE("/api/v1/policies/{id}", {
          params: { path: { id } },
        }),
      );
    },
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: aegisQueryKeys.policies });
      await options?.onSuccess?.(...args);
    },
  });
}

export function useScans(
  client: AegisClient,
  query?: ScansQuery,
  options?: Omit<UseQueryOptions<Schemas["PaginatedScansResponse"]>, "queryKey" | "queryFn">,
) {
  return useQuery({
    queryKey: aegisQueryKeys.scans(query),
    queryFn: async () =>
      unwrapApiResult(await client.GET("/api/v1/scans", { params: { query } })),
    ...options,
  });
}

export function useScanDetail(
  client: AegisClient,
  id: string,
  options?: Omit<UseQueryOptions<Schemas["ScanDetailResponse"]>, "queryKey" | "queryFn">,
) {
  return useQuery({
    queryKey: aegisQueryKeys.scanDetail(id),
    queryFn: async () =>
      unwrapApiResult(await client.GET("/api/v1/scans/{id}", { params: { path: { id } } })),
    enabled: Boolean(id),
    ...options,
  });
}

export function useCreateScanMutation(
  client: AegisClient,
  options?: UseMutationOptions<Schemas["ScanJobResponse"], unknown, Schemas["CreateScanRequest"]>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async (body: Schemas["CreateScanRequest"]) =>
      unwrapApiResult(await client.POST("/api/v1/scans", { body })),
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: ["aegis", "scans"] });
      await options?.onSuccess?.(...args);
    },
  });
}

export function useComplianceHistory(
  client: AegisClient,
  query?: ComplianceHistoryQuery,
  options?: Omit<UseQueryOptions<Schemas["ComplianceHistoryResponse"]>, "queryKey" | "queryFn">,
) {
  return useQuery({
    queryKey: aegisQueryKeys.complianceHistory(query),
    queryFn: async () =>
      unwrapApiResult(
        await client.GET("/api/v1/compliance/history", { params: { query } }),
      ),
    ...options,
  });
}

export function useComplianceFindings(
  client: AegisClient,
  query?: ComplianceFindingsQuery,
  options?: Omit<
    UseQueryOptions<Schemas["PaginatedComplianceFindingsResponse"]>,
    "queryKey" | "queryFn"
  >,
) {
  return useQuery({
    queryKey: aegisQueryKeys.complianceFindings(query),
    queryFn: async () =>
      unwrapApiResult(
        await client.GET("/api/v1/findings/compliance", { params: { query } }),
      ),
    ...options,
  });
}

export function useVulnerabilityFindings(
  client: AegisClient,
  query?: VulnerabilityFindingsQuery,
  options?: Omit<
    UseQueryOptions<Schemas["PaginatedVulnerabilityFindingsResponse"]>,
    "queryKey" | "queryFn"
  >,
) {
  return useQuery({
    queryKey: aegisQueryKeys.vulnerabilityFindings(query),
    queryFn: async () =>
      unwrapApiResult(
        await client.GET("/api/v1/findings/vulnerabilities", { params: { query } }),
      ),
    ...options,
  });
}

export function useAuditLogs(
  client: AegisClient,
  query?: AuditLogsQuery,
  options?: Omit<UseQueryOptions<Schemas["PaginatedAuditLogsResponse"]>, "queryKey" | "queryFn">,
) {
  return useQuery({
    queryKey: aegisQueryKeys.auditLogs(query),
    queryFn: async () =>
      unwrapApiResult(await client.GET("/api/v1/audit-logs", { params: { query } })),
    ...options,
  });
}

export function useRemediations(
  client: AegisClient,
  query?: RemediationsQuery,
  options?: Omit<UseQueryOptions<Schemas["PaginatedRemediationsResponse"]>, "queryKey" | "queryFn">,
) {
  return useQuery({
    queryKey: aegisQueryKeys.remediations(query),
    queryFn: async () =>
      unwrapApiResult(await client.GET("/api/v1/remediations", { params: { query } })),
    ...options,
  });
}

export function useCreateRemediationMutation(
  client: AegisClient,
  options?: UseMutationOptions<
    Schemas["RemediationRequestResponse"],
    unknown,
    Schemas["CreateRemediationRequest"]
  >,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async (body: Schemas["CreateRemediationRequest"]) =>
      unwrapApiResult(await client.POST("/api/v1/remediations", { body })),
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: ["aegis", "remediations"] });
      await options?.onSuccess?.(...args);
    },
  });
}

export function useApproveRemediationMutation(
  client: AegisClient,
  options?: UseMutationOptions<
    Schemas["RemediationRequestResponse"],
    unknown,
    { id: string; body?: Schemas["ApproveRemediationRequest"] }
  >,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async ({ id, body }) =>
      unwrapApiResult(
        await client.POST("/api/v1/remediations/{id}/approve", {
          params: { path: { id } },
          ...(body ? { body } : {}),
        }),
      ),
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: ["aegis", "remediations"] });
      await options?.onSuccess?.(...args);
    },
  });
}

export function useRejectRemediationMutation(
  client: AegisClient,
  options?: UseMutationOptions<
    Schemas["RemediationRequestResponse"],
    unknown,
    { id: string; body: Schemas["RejectRemediationRequest"] }
  >,
) {
  const queryClient = useQueryClient();
  return useMutation({
    ...options,
    mutationFn: async ({ id, body }) =>
      unwrapApiResult(
        await client.POST("/api/v1/remediations/{id}/reject", {
          params: { path: { id } },
          body,
        }),
      ),
    onSuccess: async (...args) => {
      await queryClient.invalidateQueries({ queryKey: ["aegis", "remediations"] });
      await options?.onSuccess?.(...args);
    },
  });
}
