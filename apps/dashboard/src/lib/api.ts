import {
  createAegisClient,
  unwrapApiResult,
  type AegisClient,
  type AegisSchemas,
} from "@aegis/api-client";
import { getStoredSession, setStoredSession } from "./auth";

export function getApiBaseUrl(): string {
  if (process.env.NEXT_PUBLIC_API_BASE_URL) {
    return process.env.NEXT_PUBLIC_API_BASE_URL;
  }
  if (
    typeof window !== "undefined" &&
    window.location?.origin &&
    window.location.origin !== "null"
  ) {
    return window.location.origin;
  }
  return "http://localhost";
}

export function createPublicAegisClient(
  fetchImpl?: typeof globalThis.fetch,
): AegisClient {
  return createAegisClient({
    baseUrl: getApiBaseUrl(),
    getAccessToken: () => null,
    fetch: fetchImpl,
  });
}

export async function refreshStoredSession(
  fetchImpl?: typeof globalThis.fetch,
): Promise<AegisSchemas["AuthTokenResponse"] | null> {
  const current = getStoredSession();
  if (!current?.refresh_token) {
    return null;
  }

  try {
    const publicClient = createPublicAegisClient(fetchImpl);
    const nextSession = unwrapApiResult(
      await publicClient.POST("/api/v1/auth/refresh", {
        body: { refresh_token: current.refresh_token },
      }),
    );
    setStoredSession(nextSession);
    return nextSession;
  } catch {
    setStoredSession(null);
    return null;
  }
}

export function createAppAegisClient(
  fetchImpl?: typeof globalThis.fetch,
): AegisClient {
  return createAegisClient({
    baseUrl: getApiBaseUrl(),
    getAccessToken: () => getStoredSession()?.access_token ?? null,
    refreshAccessToken: async () => {
      const refreshed = await refreshStoredSession(fetchImpl);
      return refreshed?.access_token ?? null;
    },
    onUnauthorized: () => {
      setStoredSession(null);
    },
    fetch: fetchImpl,
  });
}

export const aegisClient: AegisClient = createAppAegisClient();
