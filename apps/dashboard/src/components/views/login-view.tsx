"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { Shield } from "lucide-react";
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

export function LoginView() {
  const router = useRouter();
  const { client, setSession, isAuthenticated } = useAppSession();
  const [serverError, setServerError] = React.useState<string | null>(null);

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
      className="flex min-h-screen items-center justify-center bg-[var(--background)] px-4 py-12"
    >
      <div className="w-full max-w-md space-y-6">
        <div className="text-center">
          <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-[var(--accent)] text-[var(--accent-foreground)]">
            <Shield className="h-6 w-6" aria-hidden="true" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight">Aegis FleetScope</h1>
          <p className="mt-1 text-sm text-[var(--muted)]">
            Sign in to manage fleet compliance, vulnerabilities, and signed remediations.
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
                    className="text-xs text-[var(--destructive)]"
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
                    className="text-xs text-[var(--destructive)]"
                  >
                    {loginForm.formState.errors.password.message}
                  </p>
                ) : null}
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="login-org-slug">Organization Slug (optional)</Label>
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
                    className="text-xs text-[var(--destructive)]"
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
            <CardTitle>Enterprise OIDC SSO</CardTitle>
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
                    className="text-xs text-[var(--destructive)]"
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
      </div>
    </main>
  );
}
