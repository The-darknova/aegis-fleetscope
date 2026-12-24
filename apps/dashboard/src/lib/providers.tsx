"use client";

import * as React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  useAuthMe,
  useLogoutMutation,
  type AegisClient,
  type AegisSchemas,
} from "@aegis/api-client";
import { aegisClient } from "./api";
import {
  getStoredSession,
  hasMinRole,
  setStoredSession,
  subscribeSession,
  type AuthTokenSession,
  type OrgRole,
} from "./auth";
import {
  useLiveEvents,
  type LiveEventsState,
} from "./sse";

interface AppSessionContextValue {
  client: AegisClient;
  session: AuthTokenSession | null;
  user: AegisSchemas["AuthMeResponse"] | null;
  isLoading: boolean;
  isAuthenticated: boolean;
  setSession: (session: AuthTokenSession | null) => void;
  logout: () => Promise<void>;
  hasRole: (minRole: OrgRole) => boolean;
  liveEvents: LiveEventsState;
}

const AppSessionContext = React.createContext<AppSessionContextValue | null>(null);
const noopSubscribe = () => () => {};

function SessionBootstrap({
  client,
  children,
}: {
  client: AegisClient;
  children: React.ReactNode;
}) {
  const hydrated = React.useSyncExternalStore(
    noopSubscribe,
    () => true,
    () => false,
  );
  const session = React.useSyncExternalStore(
    subscribeSession,
    getStoredSession,
    () => null,
  );

  const authMeQuery = useAuthMe(client, {
    enabled: Boolean(session?.access_token),
    retry: false,
  });

  const logoutMutation = useLogoutMutation(client);

  const liveEvents = useLiveEvents({
    enabled: Boolean(session?.access_token),
    accessToken: session?.access_token ?? null,
  });

  const setSession = React.useCallback((next: AuthTokenSession | null) => {
    setStoredSession(next);
  }, []);

  const logout = React.useCallback(async () => {
    const current = getStoredSession();
    if (current?.refresh_token) {
      try {
        await logoutMutation.mutateAsync({
          refresh_token: current.refresh_token,
        });
      } catch {
        // Clear client session even if server logout already expired.
      }
    }
    setStoredSession(null);
  }, [logoutMutation]);

  const role = authMeQuery.data?.role ?? session?.role ?? null;
  const hasRole = React.useCallback(
    (minRole: OrgRole) => hasMinRole(role, minRole),
    [role],
  );

  const value: AppSessionContextValue = {
    client,
    session,
    user: authMeQuery.data ?? null,
    isLoading: !hydrated || (Boolean(session?.access_token) && authMeQuery.isLoading),
    isAuthenticated: Boolean(session?.access_token),
    setSession,
    logout,
    hasRole,
    liveEvents,
  };

  return (
    <AppSessionContext.Provider value={value}>
      {children}
    </AppSessionContext.Provider>
  );
}

export function AppProviders({
  children,
  client = aegisClient,
}: {
  children: React.ReactNode;
  client?: AegisClient;
}) {
  const [queryClient] = React.useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: 10_000,
            retry: 1,
            refetchOnWindowFocus: false,
          },
        },
      }),
  );

  return (
    <QueryClientProvider client={queryClient}>
      <SessionBootstrap client={client}>{children}</SessionBootstrap>
    </QueryClientProvider>
  );
}

export function useAppSession(): AppSessionContextValue {
  const ctx = React.useContext(AppSessionContext);
  if (!ctx) {
    throw new Error("useAppSession must be used inside AppProviders");
  }
  return ctx;
}
