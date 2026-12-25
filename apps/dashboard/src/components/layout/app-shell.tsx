"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  FileWarning,
  KeyRound,
  LogOut,
  Menu,
  Moon,
  Search,
  Server,
  Shield,
  ShieldCheck,
  Sun,
  Target,
  Wrench,
  X,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useAppSession } from "@/lib/providers";
import { cn } from "@/lib/utils";

const THEME_STORAGE_KEY = "aegis-theme";
const THEME_EVENT_NAME = "aegis-theme-change";

interface NavItem {
  href: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  visible?: (role: string | undefined | null) => boolean;
}

const OPERATIONS_ITEMS: NavItem[] = [
  { href: "/", label: "Overview", icon: Activity },
  { href: "/inventory", label: "Inventory", icon: Server },
];

const COMPLIANCE_ITEMS: NavItem[] = [
  { href: "/findings", label: "Findings", icon: FileWarning },
  { href: "/remediations", label: "Remediations", icon: Wrench },
  { href: "/policies", label: "Policies & Tokens", icon: KeyRound },
];

const GOVERNANCE_ITEMS: NavItem[] = [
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

  const theme = React.useSyncExternalStore(
    subscribeTheme,
    readStoredTheme,
    () => "dark" as const,
  );
  const [mobileMenuOpen, setMobileMenuOpen] = React.useState(false);
  const [quickQuery, setQuickQuery] = React.useState("");
  const searchInputRef = React.useRef<HTMLInputElement | null>(null);

  React.useEffect(() => {
    if (!isLoading && !isAuthenticated) {
      router.replace("/login");
    }
  }, [isLoading, isAuthenticated, router]);

  React.useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        searchInputRef.current?.focus();
      } else if (event.key === "Escape" && mobileMenuOpen) {
        setMobileMenuOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [mobileMenuOpen]);

  const selectTheme = (nextTheme: "dark" | "light") => {
    applyThemeToDocument(nextTheme);
  };

  const handleLogout = async () => {
    await logout();
    router.push("/login");
  };

  const handleQuickSearchSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    const trimmed = quickQuery.trim();
    if (!trimmed) return;
    if (trimmed.toUpperCase().startsWith("CVE-") || trimmed.includes("xccdf")) {
      router.push("/findings");
    } else {
      router.push("/inventory");
    }
  };

  const darkMode = theme === "dark";
  const role = user?.role ?? session?.role ?? null;
  const visibleGovernance = GOVERNANCE_ITEMS.filter((item) =>
    item.visible ? item.visible(role) : true,
  );

  const isActiveRoute = (href: string) =>
    href === "/" ? pathname === "/" : pathname.startsWith(href);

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

  const renderSidebarContent = (isDrawer: boolean) => (
    <div className="flex h-full flex-col justify-between gap-4 p-3">
      <div className="space-y-4">
        {/* Brand Header */}
        <div className="flex items-center justify-between px-2 py-1">
          <Link
            href="/"
            className="flex items-center gap-2.5 text-[var(--foreground)]"
          >
            <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg bg-gradient-to-br from-[#F97316] via-[#EA580C] to-[#DC2626] text-white shadow-sm">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <div className="truncate text-sm font-semibold tracking-tight">
                Aegis FleetScope
              </div>
              <div className="flex items-center gap-1.5 text-[11px] text-[var(--muted)]">
                <span className="font-mono">v3.0</span>
                <span aria-hidden="true">-</span>
                <span className="truncate">Control Plane</span>
              </div>
            </div>
          </Link>
          {isDrawer ? (
            <Button
              variant="ghost"
              size="icon"
              onClick={() => setMobileMenuOpen(false)}
              aria-label="Close navigation menu"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </Button>
          ) : null}
        </div>

        {/* Grouped Navigation */}
        <nav aria-label={isDrawer ? "Mobile primary" : "Primary"} className="space-y-4">
          {/* Operations */}
          <div>
            <p className="px-2.5 pb-1.5 text-[10px] font-semibold uppercase tracking-widest text-[var(--muted)]">
              Operations
            </p>
            <ul className="space-y-0.5">
              {OPERATIONS_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = isActiveRoute(item.href);
                return (
                  <li key={item.href}>
                    <Link
                      href={item.href}
                      onClick={() => isDrawer && setMobileMenuOpen(false)}
                      aria-current={active ? "page" : undefined}
                      className={cn(
                        "flex items-center gap-2.5 rounded-lg border border-transparent px-2.5 py-2 text-sm font-medium transition-colors",
                        active
                          ? "ember-active-glow text-[var(--foreground)]"
                          : "text-[var(--muted)] hover:bg-[var(--surface-elevated)] hover:text-[var(--foreground)]",
                      )}
                    >
                      <Icon
                        className={cn(
                          "h-4 w-4 shrink-0",
                          active ? "text-[var(--ember)]" : "text-[var(--muted)]",
                        )}
                        aria-hidden="true"
                      />
                      <span>{item.label}</span>
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>

          {/* Compliance with Platform-style 1px L-branch tree connectors */}
          <div>
            <p className="px-2.5 pb-1.5 text-[10px] font-semibold uppercase tracking-widest text-[var(--muted)]">
              Compliance
            </p>
            <ul className="nav-tree space-y-1">
              {COMPLIANCE_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = isActiveRoute(item.href);
                return (
                  <li key={item.href} className="nav-tree-item">
                    <Link
                      href={item.href}
                      onClick={() => isDrawer && setMobileMenuOpen(false)}
                      aria-current={active ? "page" : undefined}
                      className={cn(
                        "flex items-center gap-2.5 rounded-lg border border-transparent px-2.5 py-1.5 text-[13px] font-medium transition-colors",
                        active
                          ? "ember-active-glow text-[var(--foreground)]"
                          : "text-[var(--muted)] hover:bg-[var(--surface-elevated)] hover:text-[var(--foreground)]",
                      )}
                    >
                      <Icon
                        className={cn(
                          "h-3.5 w-3.5 shrink-0",
                          active ? "text-[var(--ember)]" : "text-[var(--muted)]",
                        )}
                        aria-hidden="true"
                      />
                      <span>{item.label}</span>
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>

          {/* Governance (RBAC filtered) */}
          {visibleGovernance.length > 0 ? (
            <div>
              <p className="px-2.5 pb-1.5 text-[10px] font-semibold uppercase tracking-widest text-[var(--muted)]">
                Governance
              </p>
              <ul className="space-y-0.5">
                {visibleGovernance.map((item) => {
                  const Icon = item.icon;
                  const active = isActiveRoute(item.href);
                  return (
                    <li key={item.href}>
                      <Link
                        href={item.href}
                        aria-current={active ? "page" : undefined}
                        className={cn(
                          "flex items-center gap-2.5 rounded-lg border border-transparent px-2.5 py-2 text-sm font-medium transition-colors",
                          active
                            ? "ember-active-glow text-[var(--foreground)]"
                            : "text-[var(--muted)] hover:bg-[var(--surface-elevated)] hover:text-[var(--foreground)]",
                        )}
                      >
                        <Icon
                          className={cn(
                            "h-4 w-4 shrink-0",
                            active ? "text-[var(--ember)]" : "text-[var(--muted)]",
                          )}
                          aria-hidden="true"
                        />
                        <span>{item.label}</span>
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </div>
          ) : null}
        </nav>
      </div>

      {/* Sidebar Bottom: Pinned Compliance Posture Target Card + Dark/Light Segmented Toggle */}
      <div className="space-y-3">
        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-[var(--foreground)]">
              <Target className="h-3.5 w-3.5 text-[var(--ember)]" aria-hidden="true" />
              <span>Posture Target</span>
            </div>
            <span className="font-mono-tabular text-[11px] font-medium text-[var(--muted)]">
              SLA 95%
            </span>
          </div>
          <div className="mt-2.5">
            <div className="threshold-track" aria-hidden="true">
              <div
                className="threshold-fill bg-gradient-to-r from-[var(--ember)] to-[var(--ember-hover)]"
                style={{ width: "85%" }}
              />
              <div className="threshold-tick" style={{ left: "95%" }} />
            </div>
          </div>
          <div className="mt-2 flex items-center justify-between text-[11px] text-[var(--muted)]">
            <span>mTLS 1.3 + Ed25519</span>
            <span className="font-mono text-[var(--ember-text)]">Active</span>
          </div>
        </div>

        {/* Dark / Light Segmented Toggle */}
        <div
          role="group"
          aria-label="Theme appearance"
          className="grid grid-cols-2 gap-1 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-1"
        >
          <button
            type="button"
            onClick={() => selectTheme("dark")}
            aria-pressed={darkMode}
            aria-label={darkMode ? "Dark mode" : "Switch to dark mode"}
            className={cn(
              "inline-flex items-center justify-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer",
              darkMode
                ? "bg-[var(--surface-elevated)] text-[var(--foreground)] border border-[var(--border-strong)] shadow-xs"
                : "text-[var(--muted)] hover:text-[var(--foreground)] border border-transparent",
            )}
          >
            <Moon className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Dark</span>
          </button>
          <button
            type="button"
            onClick={() => selectTheme("light")}
            aria-pressed={!darkMode}
            aria-label={!darkMode ? "Light mode" : "Switch to light mode"}
            className={cn(
              "inline-flex items-center justify-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer",
              !darkMode
                ? "bg-[var(--surface-elevated)] text-[var(--foreground)] border border-[var(--border-strong)] shadow-xs"
                : "text-[var(--muted)] hover:text-[var(--foreground)] border border-transparent",
            )}
          >
            <Sun className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Light</span>
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[var(--background)] text-[var(--foreground)]">
      <a
        href="#main-content"
        className="visually-hidden fixed left-3 top-3 z-50 rounded-lg bg-[var(--primary)] px-3 py-2 text-sm font-medium text-[var(--primary-foreground)]"
      >
        Skip to main content
      </a>

      <div className="flex min-h-screen">
        {/* Persistent Desktop Left Sidebar */}
        <aside className="sticky top-0 hidden h-screen w-[252px] shrink-0 flex-col border-r border-[var(--sidebar-border)] bg-[var(--sidebar-bg)] lg:flex">
          {renderSidebarContent(false)}
        </aside>

        {/* Mobile Slide-Over Drawer (conditionally mounted to avoid duplicate nav links) */}
        {mobileMenuOpen ? (
          <div className="fixed inset-0 z-50 flex lg:hidden">
            <div
              className="fixed inset-0 bg-black/60 backdrop-blur-xs"
              aria-hidden="true"
              onClick={() => setMobileMenuOpen(false)}
            />
            <aside className="relative z-10 flex h-full w-[268px] max-w-[85vw] flex-col border-r border-[var(--sidebar-border)] bg-[var(--sidebar-bg)] shadow-[var(--popover-shadow)]">
              {renderSidebarContent(true)}
            </aside>
          </div>
        ) : null}

        {/* Main Column */}
        <div className="flex min-w-0 flex-1 flex-col">
          {/* Sticky Top Bar */}
          <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-[var(--border-subtle)] bg-[var(--topbar-bg)] px-4 backdrop-blur-md sm:px-6 lg:px-8">
            <div className="flex min-w-0 flex-1 items-center gap-3">
              <Button
                variant="ghost"
                size="icon"
                className="lg:hidden"
                onClick={() => setMobileMenuOpen(true)}
                aria-label="Open navigation menu"
              >
                <Menu className="h-4 w-4" aria-hidden="true" />
              </Button>

              <form
                onSubmit={handleQuickSearchSubmit}
                className="relative hidden w-full max-w-xs sm:block"
              >
                <Search
                  className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--muted)]"
                  aria-hidden="true"
                />
                <input
                  ref={searchInputRef}
                  type="search"
                  value={quickQuery}
                  onChange={(e) => setQuickQuery(e.target.value)}
                  placeholder="Jump to host, CVE, rule..."
                  aria-label="Quick search"
                  className="h-8 w-full rounded-lg border border-[var(--border)] bg-[var(--input-bg)] pl-8 pr-14 text-xs text-[var(--foreground)] placeholder:text-[var(--muted)] transition-colors focus-visible:border-[var(--ember)] focus-visible:outline-none"
                />
                <kbd className="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 rounded border border-[var(--border)] bg-[var(--surface-elevated)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--muted)]">
                  Cmd+K
                </kbd>
              </form>
            </div>

            <div className="flex shrink-0 items-center gap-2.5">
              <Badge
                variant={
                  liveEvents.connectionState === "connected"
                    ? "success"
                    : liveEvents.connectionState === "error"
                      ? "destructive"
                      : "warning"
                }
              >
                <span
                  className={cn(
                    "inline-block h-1.5 w-1.5 rounded-full",
                    liveEvents.connectionState === "connected"
                      ? "bg-[var(--success)] sse-pulse-dot"
                      : liveEvents.connectionState === "error"
                        ? "bg-[var(--destructive)]"
                        : "bg-[var(--warning)]",
                  )}
                  aria-hidden="true"
                />
                {liveStateLabel(liveEvents.connectionState)}
              </Badge>

              {user ? (
                <div className="hidden items-center gap-2 text-xs text-[var(--muted)] md:flex">
                  <span className="max-w-[180px] truncate font-medium text-[var(--foreground)]">
                    {user.email}
                  </span>
                  <Badge variant="outline" className="capitalize">
                    {user.role}
                  </Badge>
                </div>
              ) : role ? (
                <Badge variant="outline" className="capitalize">
                  {role}
                </Badge>
              ) : null}

              <Button variant="outline" size="sm" onClick={handleLogout}>
                <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Sign out</span>
              </Button>
            </div>
          </header>

          {/* Main Content Area */}
          <main
            id="main-content"
            className="mx-auto w-full max-w-[1400px] flex-1 px-4 py-6 sm:px-6 lg:px-8"
          >
            <div className="mb-6 flex flex-col justify-between gap-4 border-b border-[var(--border-subtle)] pb-4 sm:flex-row sm:items-end">
              <div>
                <h1 className="text-2xl font-bold tracking-tight text-[var(--foreground)]">
                  {title}
                </h1>
                {description ? (
                  <p className="mt-1 text-sm text-[var(--muted)]">
                    {description}
                  </p>
                ) : null}
              </div>
              {actions ? (
                <div className="flex flex-wrap items-center gap-2">
                  {actions}
                </div>
              ) : null}
            </div>

            {children}
          </main>
        </div>
      </div>
    </div>
  );
}
