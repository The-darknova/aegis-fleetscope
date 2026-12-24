"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  FileWarning,
  KeyRound,
  LogOut,
  Moon,
  Server,
  Shield,
  ShieldCheck,
  Sun,
  Wrench,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useAppSession } from "@/lib/providers";
import { cn } from "@/lib/utils";

interface NavItem {
  href: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  visible?: (role: string | undefined | null) => boolean;
}

const NAV_ITEMS: NavItem[] = [
  { href: "/", label: "Overview", icon: Activity },
  { href: "/inventory", label: "Inventory", icon: Server },
  { href: "/findings", label: "Findings", icon: FileWarning },
  { href: "/remediations", label: "Remediations", icon: Wrench },
  { href: "/policies", label: "Policies & Tokens", icon: KeyRound },
  {
    href: "/admin",
    label: "Admin & Audit",
    icon: ShieldCheck,
    visible: (role) => role?.toLowerCase() !== "operator",
  },
];

function liveStateLabel(state: string): string {
  switch (state) {
    case "connected":
      return "Live SSE";
    case "connecting":
      return "Connecting";
    case "reconnecting":
      return "Reconnecting";
    case "error":
      return "Stream Error";
    default:
      return "Idle";
  }
}

export function AppShell({
  title,
  description,
  actions,
  children,
}: {
  title: string;
  description?: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
}) {
  const pathname = usePathname();
  const router = useRouter();
  const { isAuthenticated, isLoading, user, session, logout, liveEvents } =
    useAppSession();
  const [themeOverride, setThemeOverride] = React.useState<"light" | "dark" | null>(
    null,
  );
  const systemPrefersDark = React.useSyncExternalStore(
    (onStoreChange) => {
      if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
        return () => {};
      }
      const mq = window.matchMedia("(prefers-color-scheme: dark)");
      mq.addEventListener("change", onStoreChange);
      return () => mq.removeEventListener("change", onStoreChange);
    },
    () =>
      typeof window !== "undefined" && typeof window.matchMedia === "function"
        ? window.matchMedia("(prefers-color-scheme: dark)").matches
        : false,
    () => false,
  );
  const darkMode = themeOverride ? themeOverride === "dark" : systemPrefersDark;

  React.useEffect(() => {
    if (!isLoading && !isAuthenticated) {
      router.replace("/login");
    }
  }, [isLoading, isAuthenticated, router]);

  const toggleTheme = () => {
    const nextDark = !darkMode;
    const nextTheme = nextDark ? "dark" : "light";
    setThemeOverride(nextTheme);
    const root = document.documentElement;
    root.classList.remove("dark", "light");
    root.classList.add(nextTheme);
  };

  const handleLogout = async () => {
    await logout();
    router.push("/login");
  };

  const role = user?.role ?? session?.role ?? null;

  if (!isAuthenticated) {
    return (
      <main id="main-content" className="mx-auto max-w-md p-8 text-center">
        <p className="text-sm text-[var(--muted)]">
          {isLoading ? "Loading session..." : "Redirecting to sign in..."}
        </p>
        {!isLoading ? (
          <div className="mt-4">
            <Button asChild variant="outline">
              <Link href="/login">Go to Login</Link>
            </Button>
          </div>
        ) : null}
      </main>
    );
  }

  return (
    <div className="min-h-screen bg-[var(--background)] text-[var(--foreground)]">
      <a
        href="#main-content"
        className="visually-hidden fixed left-3 top-3 z-50 rounded-md bg-[var(--primary)] px-3 py-2 text-sm font-medium text-[var(--primary-foreground)]"
      >
        Skip to main content
      </a>

      <header className="sticky top-0 z-30 border-b border-[var(--border-subtle)] bg-[var(--surface)]/95 backdrop-blur-xs">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <Link
              href="/"
              className="flex items-center gap-2 font-semibold tracking-tight text-[var(--foreground)]"
            >
              <Shield className="h-5 w-5 text-[var(--primary)]" aria-hidden="true" />
              <span>Aegis FleetScope</span>
            </Link>
            <Badge
              variant={
                liveEvents.connectionState === "connected"
                  ? "success"
                  : liveEvents.connectionState === "error"
                    ? "destructive"
                    : "secondary"
              }
            >
              <span
                className={cn(
                  "mr-1.5 inline-block h-2 w-2 rounded-full",
                  liveEvents.connectionState === "connected"
                    ? "bg-emerald-500"
                    : liveEvents.connectionState === "error"
                      ? "bg-red-500"
                      : "bg-amber-500",
                )}
                aria-hidden="true"
              />
              {liveStateLabel(liveEvents.connectionState)}
            </Badge>
          </div>

          <div className="flex items-center gap-2">
            {user ? (
              <div className="hidden items-center gap-2 text-xs text-[var(--muted)] md:flex">
                <span>{user.email}</span>
                <Badge variant="outline">{user.role}</Badge>
              </div>
            ) : role ? (
              <Badge variant="outline">{role}</Badge>
            ) : null}

            <Button
              variant="ghost"
              size="icon"
              onClick={toggleTheme}
              aria-label={darkMode ? "Switch to light mode" : "Switch to dark mode"}
            >
              {darkMode ? (
                <Sun className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Moon className="h-4 w-4" aria-hidden="true" />
              )}
            </Button>

            <Button variant="outline" size="sm" onClick={handleLogout}>
              <LogOut className="h-4 w-4" aria-hidden="true" />
              <span>Sign out</span>
            </Button>
          </div>
        </div>

        <nav
          aria-label="Primary"
          className="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-4 pb-2 sm:px-6"
        >
          {NAV_ITEMS.filter((item) =>
            item.visible ? item.visible(role) : true,
          ).map((item) => {
            const Icon = item.icon;
            const active =
              item.href === "/"
                ? pathname === "/"
                : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                aria-current={active ? "page" : undefined}
                className={cn(
                  "inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-3 py-1.5 text-sm font-medium transition-colors",
                  active
                    ? "bg-[var(--accent)] text-[var(--accent-foreground)]"
                    : "text-[var(--muted)] hover:bg-[var(--surface-elevated)] hover:text-[var(--foreground)]",
                )}
              >
                <Icon className="h-4 w-4" aria-hidden="true" />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>
      </header>

      <main id="main-content" className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
        <div className="mb-6 flex flex-col justify-between gap-4 border-b border-[var(--border-subtle)] pb-4 sm:flex-row sm:items-end">
          <div>
            <h1 className="text-2xl font-bold tracking-tight">{title}</h1>
            {description ? (
              <p className="mt-1 text-sm text-[var(--muted)]">{description}</p>
            ) : null}
          </div>
          {actions ? <div className="flex flex-wrap gap-2">{actions}</div> : null}
        </div>

        {children}
      </main>
    </div>
  );
}
