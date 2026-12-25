import { Badge, type BadgeProps } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

export function StatusBadge({
  status,
  className,
}: {
  status: string;
  className?: string;
}) {
  const normalized = status.toLowerCase();
  let variant: BadgeProps["variant"] = "secondary";
  let dotColor = "bg-[var(--muted)]";

  if (
    normalized === "online" ||
    normalized === "completed" ||
    normalized === "succeeded" ||
    normalized === "executed" ||
    normalized === "pass" ||
    normalized === "fixed" ||
    normalized === "resolved" ||
    normalized === "success" ||
    normalized === "approved" ||
    normalized === "healthy"
  ) {
    variant = "success";
    dotColor = "bg-[var(--success)]";
  } else if (
    normalized === "high" ||
    normalized === "drifting"
  ) {
    variant = "ember";
    dotColor = "bg-[var(--ember)]";
  } else if (
    normalized === "pending_approval" ||
    normalized === "queued" ||
    normalized === "running" ||
    normalized === "enrolling" ||
    normalized === "medium" ||
    normalized === "new" ||
    normalized === "warning" ||
    normalized === "partial"
  ) {
    variant = "warning";
    dotColor = "bg-[var(--warning)]";
  } else if (
    normalized === "low" ||
    normalized === "info"
  ) {
    variant = "info";
    dotColor = "bg-[var(--info)]";
  } else if (
    normalized === "revoked" ||
    normalized === "failed" ||
    normalized === "fail" ||
    normalized === "critical" ||
    normalized === "regressed" ||
    normalized === "rejected" ||
    normalized === "expired" ||
    normalized === "denied" ||
    normalized === "error" ||
    normalized === "offline"
  ) {
    variant = "destructive";
    dotColor = "bg-[var(--destructive)]";
  }

  return (
    <Badge variant={variant} className={className}>
      <span
        className={cn("h-1.5 w-1.5 shrink-0 rounded-full", dotColor)}
        aria-hidden="true"
      />
      {status}
    </Badge>
  );
}
