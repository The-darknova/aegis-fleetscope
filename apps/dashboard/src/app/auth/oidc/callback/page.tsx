import * as React from "react";
import { OidcCallbackView } from "@/components/views/oidc-callback-view";

export default function OidcCallbackPage() {
  return (
    <React.Suspense
      fallback={
        <main
          id="main-content"
          className="flex min-h-screen items-center justify-center p-6 text-sm text-[var(--muted)]"
        >
          Completing OIDC sign in...
        </main>
      }
    >
      <OidcCallbackView />
    </React.Suspense>
  );
}
