import { Badge, type BadgeProps } from "@/components/ui/badge";

export function StatusBadge({
  status,
}: {
  status: string;
}) {
  const normalized = status.toLowerCase();
  let variant: BadgeProps["variant"] = "secondary";

  if (
    normalized === "online" ||
    normalized === "completed" ||
    normalized === "executed" ||
    normalized === "pass" ||
    normalized === "fixed" ||
    normalized === "resolved" ||
    normalized === "success" ||
    normalized === "approved"
  ) {
    variant = "success";
  } else if (
    normalized === "pending_approval" ||
    normalized === "queued" ||
    normalized === "running" ||
    normalized === "enrolling" ||
    normalized === "medium" ||
    normalized === "new" ||
    normalized === "warning"
  ) {
    variant = "warning";
  } else if (
    normalized === "revoked" ||
    normalized === "failed" ||
    normalized === "fail" ||
    normalized === "critical" ||
    normalized === "high" ||
    normalized === "regressed" ||
    normalized === "rejected" ||
    normalized === "expired" ||
    normalized === "denied" ||
    normalized === "error" ||
    normalized === "offline"
  ) {
    variant = "destructive";
  }

  return <Badge variant={variant}>{status}</Badge>;
}
