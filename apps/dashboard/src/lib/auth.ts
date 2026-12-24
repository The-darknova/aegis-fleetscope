import type { AegisSchemas } from "@aegis/api-client";

export type AuthTokenSession = AegisSchemas["AuthTokenResponse"];
export type OrgRole = "auditor" | "operator" | "admin" | "owner";

const STORAGE_KEY = "aegis.session.v1";

const ROLE_RANK: Record<OrgRole, number> = {
  auditor: 1,
  operator: 2,
  admin: 3,
  owner: 4,
};

let memorySession: AuthTokenSession | null = null;
const listeners = new Set<() => void>();

function notifyListeners(): void {
  for (const listener of listeners) {
    listener();
  }
}

export function getStoredSession(): AuthTokenSession | null {
  if (memorySession) {
    return memorySession;
  }
  if (typeof window === "undefined") {
    return null;
  }
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return null;
    }
    const parsed = JSON.parse(raw) as AuthTokenSession;
    if (!parsed?.access_token || !parsed?.refresh_token) {
      return null;
    }
    memorySession = parsed;
    return parsed;
  } catch {
    return null;
  }
}

export function setStoredSession(session: AuthTokenSession | null): void {
  memorySession = session;
  if (typeof window !== "undefined") {
    try {
      if (session) {
        window.localStorage.setItem(STORAGE_KEY, JSON.stringify(session));
      } else {
        window.localStorage.removeItem(STORAGE_KEY);
      }
    } catch {
      // Ignore storage quota / private mode restrictions; memorySession remains active.
    }
  }
  notifyListeners();
}

export function subscribeSession(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function hasMinRole(role: string | undefined | null, minRole: OrgRole): boolean {
  if (!role) {
    return false;
  }
  const normalized = role.toLowerCase() as OrgRole;
  const currentRank = ROLE_RANK[normalized] ?? 0;
  return currentRank >= ROLE_RANK[minRole];
}

export function formatApiError(error: unknown): string {
  if (!error) {
    return "An unexpected error occurred.";
  }
  if (typeof error === "string") {
    return error;
  }
  if (error instanceof Error) {
    return error.message;
  }
  if (typeof error === "object") {
    const maybe = error as { message?: unknown; code?: unknown };
    if (typeof maybe.message === "string" && maybe.message.length > 0) {
      return typeof maybe.code === "string"
        ? `${maybe.code}: ${maybe.message}`
        : maybe.message;
    }
  }
  return "Request failed. Please try again.";
}
