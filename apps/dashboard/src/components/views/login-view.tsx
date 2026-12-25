"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { KeyRound, Moon, Shield, Sun } from "lucide-react";
import { useLoginMutation, useOidcStartMutation } from "@aegis/api-client";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { formatApiError } from "@/lib/auth";
import { useAppSession } from "@/lib/providers";
import {
  loginSchema,
  oidcStartSchema,
  type LoginFormValues,
  type OidcStartFormValues,
} from "@/lib/schemas";
import { cn } from "@/lib/utils";

const THEME_STORAGE_KEY = "aegis-theme";
const THEME_EVENT_NAME = "aegis-theme-change";

function readStoredTheme(): "dark" | "light" {
  if (typeof window === "undefined") return "dark";
  try {
    return window.localStorage.getItem(THEME_STORAGE_KEY) === "light"
      ? "light"
      : "dark";
  } catch {
    return "dark";
  }
}

function subscribeTheme(onStoreChange: () => void): () => void {
  if (typeof window === "undefined") return () => {};
  const handleChange = () => onStoreChange();
  window.addEventListener("storage", handleChange);
  window.addEventListener(THEME_EVENT_NAME, handleChange);
  return () => {
    window.removeEventListener("storage", handleChange);
    window.removeEventListener(THEME_EVENT_NAME, handleChange);
  };
}

function applyThemeToDocument(theme: "dark" | "light") {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.classList.remove("dark", "light");
  root.classList.add(theme);
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // Ignore storage write errors in restricted browsing contexts.
  }
  window.dispatchEvent(new Event(THEME_EVENT_NAME));
}

export function LoginView() {
  const router = useRouter();
  const { client, setSession, isAuthenticated } = useAppSession();
  const [serverError, setServerError] = React.useState<string | null>(null);

  const theme = React.useSyncExternalStore(
    subscribeTheme,
    readStoredTheme,
    () => "dark" as const,
  );
  const darkMode = theme === "dark";

  React.useEffect(() => {
    if (isAuthenticated) {
      router.replace("/");
    }
  }, [isAuthenticated, router]);

  const loginForm = useForm<LoginFormValues>({
    resolver: zodResolver(loginSchema),
    defaultValues: {
      email: "",
      password: "",
      org_slug: "",
    },
  });

  const oidcForm = useForm<OidcStartFormValues>({
    resolver: zodResolver(oidcStartSchema),
    defaultValues: {
      org_slug: "",
    },
  });

  const loginMutation = useLoginMutation(client, {
    onSuccess: (tokens) => {
      setSession(tokens);
      router.push("/");
    },
    onError: (err) => {
      setServerError(formatApiError(err));
    },
  });

  const oidcMutation = useOidcStartMutation(client, {
    onSuccess: (res) => {
      window.location.assign(res.authorization_url);
    },
    onError: (err) => {
      setServerError(formatApiError(err));
    },
  });

  const onLocalSubmit = (values: LoginFormValues) => {
    setServerError(null);
    loginMutation.mutate({
      email: values.email,
      password: values.password,
      org_slug: values.org_slug?.trim() ? values.org_slug.trim() : null,
    });
  };

  const onOidcSubmit = (values: OidcStartFormValues) => {
    setServerError(null);
    oidcMutation.mutate(values.org_slug.trim());
  };

  return (
    <main
      id="main-content"
      className="relative flex min-h-screen items-center justify-center overflow-hidden bg-[var(--background)] px-4 py-12"
    >
      {/* Subtle Obsidian Path atmospheric glow */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0"
        style={{
          backgroundImage:
            "radial-gradient(ellipse 60% 40% at 50% 0%, var(--ember-soft), transparent 68%)",
        }}
      />

      {/* Top-right Dark / Light Theme Toggle */}
      <div className="absolute right-4 top-4 z-10 sm:right-6 sm:top-6">
        <div
          role="group"
          aria-label="Theme appearance"
          className="inline-grid grid-cols-2 gap-1 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-1 shadow-xs"
        >
          <button
            type="button"
            onClick={() => applyThemeToDocument("dark")}
            aria-pressed={darkMode}
            aria-label={darkMode ? "Dark mode" : "Switch to dark mode"}
            className={cn(
              "inline-flex items-center justify-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer",
              darkMode
                ? "border border-[var(--border-strong)] bg-[var(--surface-elevated)] text-[var(--foreground)]"
                : "border border-transparent text-[var(--muted)] hover:text-[var(--foreground)]",
            )}
          >
            <Moon className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Dark</span>
          </button>
          <button
            type="button"
            onClick={() => applyThemeToDocument("light")}
            aria-pressed={!darkMode}
            aria-label={!darkMode ? "Light mode" : "Switch to light mode"}
            className={cn(
              "inline-flex items-center justify-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer",
              !darkMode
                ? "border border-[var(--border-strong)] bg-[var(--surface-elevated)] text-[var(--foreground)]"
                : "border border-transparent text-[var(--muted)] hover:text-[var(--foreground)]",
            )}
          >
            <Sun className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Light</span>
          </button>
        </div>
      </div>

      <div className="relative z-10 w-full max-w-md space-y-5">
        <div className="text-center">
          <div className="mx-auto mb-3.5 grid h-12 w-12 place-items-center rounded-xl bg-gradient-to-br from-[#F97316] via-[#EA580C] to-[#DC2626] text-white shadow-md">
            <Shield className="h-6 w-6" aria-hidden="true" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--foreground)]">
            Aegis FleetScope
          </h1>
          <p className="mt-1 text-sm text-[var(--muted)]">
            Sign in to manage fleet compliance, vulnerabilities, and signed
            remediations.
          </p>
        </div>

        {serverError ? (
          <Alert variant="destructive">
            <AlertTitle>Authentication failed</AlertTitle>
            <AlertDescription>{serverError}</AlertDescription>
          </Alert>
        ) : null}

        <Card>
          <CardHeader>
            <CardTitle>Local Account Sign In</CardTitle>
            <CardDescription>
              Authenticate using your organization credentials.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form
              onSubmit={loginForm.handleSubmit(onLocalSubmit)}
              noValidate
              className="space-y-4"
            >
              <div className="space-y-1.5">
                <Label htmlFor="login-email">
                  Email <span aria-hidden="true">*</span>
                </Label>
                <Input
                  id="login-email"
                  type="email"
                  autoComplete="email"
                  autoCapitalize="none"
                  spellCheck={false}
                  aria-required="true"
                  aria-invalid={!!loginForm.formState.errors.email}
                  aria-describedby={
                    loginForm.formState.errors.email
                      ? "login-email-error"
                      : undefined
                  }
                  placeholder="admin@aegis.local"
                  {...loginForm.register("email")}
                />
                {loginForm.formState.errors.email ? (
                  <p
                    id="login-email-error"
                    role="alert"
                    className="text-xs text-[var(--destructive-text)]"
                  >
                    {loginForm.formState.errors.email.message}
                  </p>
                ) : null}
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="login-password">
                  Password <span aria-hidden="true">*</span>
                </Label>
                <Input
                  id="login-password"
                  type="password"
                  autoComplete="current-password"
                  aria-required="true"
                  aria-invalid={!!loginForm.formState.errors.password}
                  aria-describedby={
                    loginForm.formState.errors.password
                      ? "login-password-error"
                      : undefined
                  }
                  {...loginForm.register("password")}
                />
                {loginForm.formState.errors.password ? (
                  <p
                    id="login-password-error"
                    role="alert"
                    className="text-xs text-[var(--destructive-text)]"
                  >
                    {loginForm.formState.errors.password.message}
                  </p>
                ) : null}
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="login-org-slug">
                  Organization Slug (optional)
                </Label>
                <Input
                  id="login-org-slug"
                  type="text"
                  autoCapitalize="none"
                  spellCheck={false}
                  aria-invalid={!!loginForm.formState.errors.org_slug}
                  aria-describedby={
                    loginForm.formState.errors.org_slug
                      ? "login-org-slug-error"
                      : undefined
                  }
                  placeholder="default-org"
                  {...loginForm.register("org_slug")}
                />
                {loginForm.formState.errors.org_slug ? (
                  <p
                    id="login-org-slug-error"
                    role="alert"
                    className="text-xs text-[var(--destructive-text)]"
                  >
                    {loginForm.formState.errors.org_slug.message}
                  </p>
                ) : null}
              </div>

              <Button
                type="submit"
                className="w-full"
                disabled={loginMutation.isPending}
              >
                {loginMutation.isPending ? "Signing in..." : "Sign in"}
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <KeyRound
                className="h-4 w-4 text-[var(--ember)]"
                aria-hidden="true"
              />
              <span>Enterprise OIDC SSO</span>
            </CardTitle>
            <CardDescription>
              Redirect to your organization identity provider via PKCE.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form
              onSubmit={oidcForm.handleSubmit(onOidcSubmit)}
              noValidate
              className="space-y-4"
            >
              <div className="space-y-1.5">
                <Label htmlFor="oidc-org-slug">
                  Organization Slug <span aria-hidden="true">*</span>
                </Label>
                <Input
                  id="oidc-org-slug"
                  type="text"
                  autoCapitalize="none"
                  spellCheck={false}
                  aria-required="true"
                  aria-invalid={!!oidcForm.formState.errors.org_slug}
                  aria-describedby={
                    oidcForm.formState.errors.org_slug
                      ? "oidc-org-slug-error"
                      : undefined
                  }
                  placeholder="acme-corp"
                  {...oidcForm.register("org_slug")}
                />
                {oidcForm.formState.errors.org_slug ? (
                  <p
                    id="oidc-org-slug-error"
                    role="alert"
                    className="text-xs text-[var(--destructive-text)]"
                  >
                    {oidcForm.formState.errors.org_slug.message}
                  </p>
                ) : null}
              </div>

              <Button
                type="submit"
                variant="outline"
                className="w-full"
                disabled={oidcMutation.isPending}
              >
                {oidcMutation.isPending
                  ? "Starting SSO..."
                  : "Sign in with OIDC SSO"}
              </Button>
            </form>
          </CardContent>
        </Card>

        <div className="flex items-center justify-center gap-2.5 pt-1 text-[11px] text-[var(--muted)]">
          <span className="font-mono">TLS 1.3 mTLS</span>
          <span aria-hidden="true">|</span>
          <span>PostgreSQL RLS Isolated</span>
          <span aria-hidden="true">|</span>
          <span>Ed25519 Signed Ops</span>
        </div>
      </div>
    </main>
  );
}
