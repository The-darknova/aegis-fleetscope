"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Shield } from "lucide-react";
import { exchangeOidcCallback } from "@aegis/api-client";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { formatApiError } from "@/lib/auth";
import { useAppSession } from "@/lib/providers";

export function OidcCallbackView() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { client, setSession } = useAppSession();
  const [errorMessage, setErrorMessage] = React.useState<string | null>(null);
  const startedRef = React.useRef(false);

  const code = searchParams.get("code")?.trim() ?? "";
  const state = searchParams.get("state")?.trim() ?? "";
  const idpError = searchParams.get("error")?.trim() ?? "";
  const idpErrorDescription =
    searchParams.get("error_description")?.trim() ?? "";

  React.useEffect(() => {
    if (startedRef.current) {
      return;
    }
    if (idpError || !code || !state) {
      return;
    }
    startedRef.current = true;

    let cancelled = false;
    void (async () => {
      try {
        const tokens = await exchangeOidcCallback(client, { code, state });
        if (cancelled) {
          return;
        }
        setSession(tokens);
        router.replace("/");
      } catch (err) {
        if (!cancelled) {
          setErrorMessage(formatApiError(err));
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [client, code, state, idpError, router, setSession]);

  const missingOrIdpError = idpError
    ? idpErrorDescription || `Identity provider returned error: ${idpError}`
    : !code || !state
      ? "Missing authorization code or state parameter in OIDC callback."
      : null;

  const activeError = missingOrIdpError ?? errorMessage;

  return (
    <main
      id="main-content"
      className="flex min-h-screen items-center justify-center bg-[var(--background)] px-4 py-12"
    >
      <Card className="w-full max-w-md">
        <CardHeader>
          <div className="mb-2 flex items-center gap-2">
            <Shield className="h-5 w-5 text-[var(--primary)]" aria-hidden="true" />
            <CardTitle>Completing OIDC Sign In</CardTitle>
          </div>
          <CardDescription>
            Verifying PKCE state and establishing your organization session.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {activeError ? (
            <>
              <Alert variant="destructive">
                <AlertTitle>SSO Login Failed</AlertTitle>
                <AlertDescription>{activeError}</AlertDescription>
              </Alert>
              <Button asChild variant="outline" className="w-full">
                <Link href="/login">Return to Sign In</Link>
              </Button>
            </>
          ) : (
            <p role="status" className="text-sm text-[var(--muted)]">
              Exchanging authorization code with identity provider...
            </p>
          )}
        </CardContent>
      </Card>
    </main>
  );
}
