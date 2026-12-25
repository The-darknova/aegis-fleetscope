"use client";

import * as React from "react";
import { Controller, useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import {
  Building2,
  ScrollText,
  ShieldCheck,
  UserPlus,
  Users,
} from "lucide-react";
import {
  useAuditLogs,
  useInviteMemberMutation,
  useOrgCurrent,
  useOrgMembers,
  useUpdateMemberMutation,
  useUpdateOrgMutation,
} from "@aegis/api-client";
import { AppShell } from "@/components/layout/app-shell";
import { StatusBadge } from "@/components/shared/status-badge";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { formatApiError } from "@/lib/auth";
import { useAppSession } from "@/lib/providers";
import {
  inviteMemberSchema,
  updateOrgSchema,
  type InviteMemberFormValues,
  type UpdateOrgFormValues,
} from "@/lib/schemas";

const PAGE_SIZE = 20;

export function AdminView() {
  const { client, hasRole, user, session, isAuthenticated } = useAppSession();
  const role = (user?.role ?? session?.role ?? "").toLowerCase();
  const isOperator = role === "operator";
  const isAdmin = hasRole("admin");
  const isOwner = hasRole("owner");
  const canViewAudit = !isOperator && hasRole("auditor");

  const [auditAction, setAuditAction] = React.useState("");
  const [auditOutcome, setAuditOutcome] = React.useState("all");
  const [auditOffset, setAuditOffset] = React.useState(0);
  const [inviteOpen, setInviteOpen] = React.useState(false);
  const [feedback, setFeedback] = React.useState<{
    kind: "success" | "error";
    message: string;
  } | null>(null);

  const orgQuery = useOrgCurrent(client, {
    enabled: isAuthenticated && !isOperator,
  });
  const membersQuery = useOrgMembers(client, {
    enabled: isAuthenticated && isAdmin,
  });
  const auditQuery = useAuditLogs(
    client,
    {
      action: auditAction.trim() || undefined,
      outcome: auditOutcome === "all" ? undefined : auditOutcome,
      limit: PAGE_SIZE,
      offset: auditOffset,
    },
    { enabled: isAuthenticated && canViewAudit },
  );

  const orgForm = useForm<UpdateOrgFormValues>({
    resolver: zodResolver(updateOrgSchema),
    values: {
      name: orgQuery.data?.name ?? "",
      require_two_person_remediation:
        orgQuery.data?.require_two_person_remediation ?? true,
    },
  });

  const inviteForm = useForm<InviteMemberFormValues>({
    resolver: zodResolver(inviteMemberSchema),
    defaultValues: {
      email: "",
      display_name: "",
      role: "auditor",
      initial_password: "",
    },
  });

  const updateOrgMutation = useUpdateOrgMutation(client, {
    onSuccess: () => {
      setFeedback({
        kind: "success",
        message: "Organization settings updated.",
      });
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const inviteMutation = useInviteMemberMutation(client, {
    onSuccess: (member) => {
      setFeedback({
        kind: "success",
        message: `Added ${member.email} as ${member.role}.`,
      });
      setInviteOpen(false);
      inviteForm.reset();
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const updateMemberMutation = useUpdateMemberMutation(client, {
    onSuccess: (member) => {
      setFeedback({
        kind: "success",
        message: `Updated ${member.email} role to ${member.role}.`,
      });
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  if (isOperator) {
    return (
      <AppShell
        title="Organization Admin & Audit Logs"
        description="Organization settings, RBAC memberships, and immutable audit trail."
      >
        <Alert variant="destructive">
          <AlertTitle>Access Restricted (403)</AlertTitle>
          <AlertDescription>
            The operator role does not have permission to view organization-wide audit logs or manage organization settings.
          </AlertDescription>
        </Alert>
      </AppShell>
    );
  }

  const members = membersQuery.data?.items ?? [];
  const auditItems = auditQuery.data?.items ?? [];
  const auditTotal = auditQuery.data?.total ?? 0;

  return (
    <AppShell
      title="Organization Admin & Audit Logs"
      description="Configure governance policies, manage RBAC memberships, and inspect append-only audit logs."
    >
      {feedback ? (
        <Alert
          variant={feedback.kind === "error" ? "destructive" : "success"}
          className="mb-6"
        >
          <AlertTitle>
            {feedback.kind === "error" ? "Operation failed" : "Saved"}
          </AlertTitle>
          <AlertDescription>{feedback.message}</AlertDescription>
        </Alert>
      ) : null}

      {/* Governance Summary Strip */}
      <div className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[var(--muted)]">
              Tenant Workspace
            </span>
            <Building2
              className="h-4 w-4 text-[var(--ember)]"
              aria-hidden="true"
            />
          </div>
          <div className="mt-2 truncate text-base font-semibold text-[var(--foreground)]">
            {orgQuery.data?.name ?? "Loading..."}
          </div>
          <div className="mt-1.5 flex items-center gap-1.5">
            <Badge variant="mono">{orgQuery.data?.slug ?? "..."}</Badge>
            <Badge
              variant={
                orgQuery.data?.oidc_configured ? "success" : "secondary"
              }
            >
              {orgQuery.data?.oidc_configured ? "OIDC" : "Local Auth"}
            </Badge>
          </div>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[var(--muted)]">
              Remediation Policy
            </span>
            <ShieldCheck
              className="h-4 w-4 text-[var(--success)]"
              aria-hidden="true"
            />
          </div>
          <div className="mt-2">
            <Badge
              variant={
                orgQuery.data?.require_two_person_remediation ?? true
                  ? "success"
                  : "warning"
              }
            >
              {orgQuery.data?.require_two_person_remediation ?? true
                ? "2-Person Required"
                : "Single Approver"}
            </Badge>
          </div>
          <p className="mt-2 text-xs text-[var(--muted)]">
            Row-Level Security isolated
          </p>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[var(--muted)]">
              RBAC Members
            </span>
            <Users className="h-4 w-4 text-[var(--info)]" aria-hidden="true" />
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono-tabular text-2xl font-bold text-[var(--foreground)]">
              {isAdmin ? members.length : "--"}
            </span>
            <Badge variant="mono">Role: {role || "unknown"}</Badge>
          </div>
          <p className="mt-1 text-xs text-[var(--muted)]">
            {isAdmin
              ? "Least-privilege tenant access"
              : "Admin role required to list"}
          </p>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[var(--muted)]">
              Audit Events
            </span>
            <ScrollText
              className="h-4 w-4 text-[var(--muted)]"
              aria-hidden="true"
            />
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono-tabular text-2xl font-bold text-[var(--foreground)]">
              {auditTotal}
            </span>
            <Badge variant="info">Append-Only</Badge>
          </div>
          <p className="mt-1 text-xs text-[var(--muted)]">
            Immutable security event ledger
          </p>
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Organization Governance</CardTitle>
            <CardDescription>
              {isOwner
                ? "Owner controls for organization identity and two-person remediation approval."
                : "Read-only governance view (owner role required to edit)."}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {orgQuery.data ? (
              <form
                onSubmit={orgForm.handleSubmit((values) =>
                  updateOrgMutation.mutate(values),
                )}
                className="space-y-4"
              >
                <div className="space-y-1.5">
                  <Label htmlFor="org-name">Organization Name</Label>
                  <Input
                    id="org-name"
                    disabled={!isOwner}
                    aria-invalid={!!orgForm.formState.errors.name}
                    {...orgForm.register("name")}
                  />
                  {orgForm.formState.errors.name ? (
                    <p
                      role="alert"
                      className="text-xs text-[var(--destructive-text)]"
                    >
                      {orgForm.formState.errors.name.message}
                    </p>
                  ) : null}
                </div>

                <div className="flex items-center gap-2.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-elevated)] px-3 py-2.5">
                  <input
                    id="org-two-person"
                    type="checkbox"
                    disabled={!isOwner}
                    className="h-4 w-4 accent-[var(--ember)]"
                    {...orgForm.register("require_two_person_remediation")}
                  />
                  <Label htmlFor="org-two-person" className="cursor-pointer">
                    Require two-person remediation approval
                  </Label>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--input-bg)] px-3 py-2 text-xs">
                  <span className="font-mono text-[var(--muted)]">
                    Slug:{" "}
                    <strong className="text-[var(--foreground)]">
                      {orgQuery.data.slug}
                    </strong>
                  </span>
                  <Badge
                    variant={
                      orgQuery.data.oidc_configured ? "success" : "secondary"
                    }
                  >
                    {orgQuery.data.oidc_configured
                      ? "OIDC Configured"
                      : "Local Auth"}
                  </Badge>
                </div>

                {isOwner ? (
                  <Button
                    type="submit"
                    disabled={updateOrgMutation.isPending}
                  >
                    {updateOrgMutation.isPending
                      ? "Saving..."
                      : "Save Organization Settings"}
                  </Button>
                ) : null}
              </form>
            ) : (
              <p className="text-sm text-[var(--muted)]">
                Loading organization settings...
              </p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2">
                <span>Organization Members</span>
                {isAdmin ? <Badge variant="mono">{members.length}</Badge> : null}
              </CardTitle>
              <CardDescription>
                {isAdmin
                  ? "Manage member roles and RBAC assignments."
                  : "Admin role required to view and manage members."}
              </CardDescription>
            </div>
            {isAdmin ? (
              <Dialog open={inviteOpen} onOpenChange={setInviteOpen}>
                <DialogTrigger asChild>
                  <Button size="sm">
                    <UserPlus className="h-4 w-4" aria-hidden="true" />
                    <span>Invite Member</span>
                  </Button>
                </DialogTrigger>
                <DialogContent>
                  <DialogHeader>
                    <DialogTitle>Invite Organization Member</DialogTitle>
                    <DialogDescription>
                      Create or link a user membership with least-privilege RBAC.
                    </DialogDescription>
                  </DialogHeader>
                  <form
                    onSubmit={inviteForm.handleSubmit((values) =>
                      inviteMutation.mutate({
                        email: values.email,
                        display_name: values.display_name,
                        role: values.role,
                        initial_password: values.initial_password?.trim()
                          ? values.initial_password.trim()
                          : null,
                      }),
                    )}
                    className="space-y-3"
                  >
                    <div className="space-y-1">
                      <Label htmlFor="inv-email">
                        Email <span aria-hidden="true">*</span>
                      </Label>
                      <Input
                        id="inv-email"
                        type="email"
                        aria-invalid={!!inviteForm.formState.errors.email}
                        {...inviteForm.register("email")}
                      />
                      {inviteForm.formState.errors.email ? (
                        <p
                          role="alert"
                          className="text-xs text-[var(--destructive-text)]"
                        >
                          {inviteForm.formState.errors.email.message}
                        </p>
                      ) : null}
                    </div>

                    <div className="space-y-1">
                      <Label htmlFor="inv-name">
                        Display Name <span aria-hidden="true">*</span>
                      </Label>
                      <Input
                        id="inv-name"
                        aria-invalid={!!inviteForm.formState.errors.display_name}
                        {...inviteForm.register("display_name")}
                      />
                      {inviteForm.formState.errors.display_name ? (
                        <p
                          role="alert"
                          className="text-xs text-[var(--destructive-text)]"
                        >
                          {inviteForm.formState.errors.display_name.message}
                        </p>
                      ) : null}
                    </div>

                    <div className="space-y-1">
                      <Label htmlFor="inv-role">Role</Label>
                      <Controller
                        control={inviteForm.control}
                        name="role"
                        render={({ field }) => (
                          <Select
                            value={field.value}
                            onValueChange={field.onChange}
                          >
                            <SelectTrigger id="inv-role">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value="auditor">auditor</SelectItem>
                              <SelectItem value="operator">operator</SelectItem>
                              <SelectItem value="admin">admin</SelectItem>
                              {isOwner ? (
                                <SelectItem value="owner">owner</SelectItem>
                              ) : null}
                            </SelectContent>
                          </Select>
                        )}
                      />
                    </div>

                    <div className="space-y-1">
                      <Label htmlFor="inv-pass">
                        Initial Password (optional, min 12 chars)
                      </Label>
                      <Input
                        id="inv-pass"
                        type="password"
                        {...inviteForm.register("initial_password")}
                      />
                      {inviteForm.formState.errors.initial_password ? (
                        <p
                          role="alert"
                          className="text-xs text-[var(--destructive-text)]"
                        >
                          {inviteForm.formState.errors.initial_password.message}
                        </p>
                      ) : null}
                    </div>

                    <DialogFooter>
                      <Button
                        type="button"
                        variant="outline"
                        onClick={() => setInviteOpen(false)}
                      >
                        Cancel
                      </Button>
                      <Button type="submit" disabled={inviteMutation.isPending}>
                        Invite
                      </Button>
                    </DialogFooter>
                  </form>
                </DialogContent>
              </Dialog>
            ) : null}
          </CardHeader>
          <CardContent>
            {!isAdmin ? (
              <p className="text-sm text-[var(--muted)]">
                Your role ({role}) does not include member administration.
              </p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Member</TableHead>
                    <TableHead>Role</TableHead>
                    <TableHead>Scope</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {members.length === 0 ? (
                    <TableRow>
                      <TableCell
                        colSpan={3}
                        className="py-6 text-center text-[var(--muted)]"
                      >
                        No members found.
                      </TableCell>
                    </TableRow>
                  ) : (
                    members.map((member) => (
                      <TableRow key={member.id}>
                        <TableCell>
                          <div className="font-medium text-[var(--foreground)]">
                            {member.display_name}
                          </div>
                          <div className="font-mono text-[11px] text-[var(--muted)]">
                            {member.email}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Select
                            value={member.role}
                            disabled={member.role === "owner" && !isOwner}
                            onValueChange={(nextRole) =>
                              updateMemberMutation.mutate({
                                id: member.id,
                                body: { role: nextRole },
                              })
                            }
                          >
                            <SelectTrigger className="h-8 w-32 text-xs">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value="auditor">auditor</SelectItem>
                              <SelectItem value="operator">operator</SelectItem>
                              <SelectItem value="admin">admin</SelectItem>
                              {isOwner ? (
                                <SelectItem value="owner">owner</SelectItem>
                              ) : null}
                            </SelectContent>
                          </Select>
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant={
                              member.allowed_host_group_ids.length === 0
                                ? "secondary"
                                : "ember"
                            }
                          >
                            {member.allowed_host_group_ids.length === 0
                              ? "All groups"
                              : `${member.allowed_host_group_ids.length} scoped`}
                          </Badge>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      </div>

      <Card className="mt-6">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <CardTitle className="flex items-center gap-2">
              <span>Append-Only Audit Logs</span>
              <Badge variant="mono">{auditTotal}</Badge>
              <Badge variant="info" className="hidden sm:inline-flex">
                Immutable
              </Badge>
            </CardTitle>
            <CardDescription>
              Immutable security, enrollment, scan, and remediation event trail.
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-2">
            <div className="w-52">
              <Label htmlFor="audit-action-filter" className="visually-hidden">
                Filter by action
              </Label>
              <Input
                id="audit-action-filter"
                placeholder="Filter action (e.g. agent.enroll)"
                value={auditAction}
                onChange={(e) => {
                  setAuditAction(e.target.value);
                  setAuditOffset(0);
                }}
              />
            </div>
            <div className="w-36">
              <Label htmlFor="audit-outcome-filter" className="visually-hidden">
                Filter by outcome
              </Label>
              <Select
                value={auditOutcome}
                onValueChange={(v) => {
                  setAuditOutcome(v);
                  setAuditOffset(0);
                }}
              >
                <SelectTrigger id="audit-outcome-filter">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All outcomes</SelectItem>
                  <SelectItem value="success">Success</SelectItem>
                  <SelectItem value="denied">Denied</SelectItem>
                  <SelectItem value="error">Error</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <Table>
            <TableCaption>
              Showing {auditTotal === 0 ? 0 : auditOffset + 1} -{" "}
              {Math.min(auditOffset + PAGE_SIZE, auditTotal)} of {auditTotal}{" "}
              events
            </TableCaption>
            <TableHeader>
              <TableRow>
                <TableHead>Occurred At</TableHead>
                <TableHead>Actor</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Resource</TableHead>
                <TableHead>Outcome</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {auditItems.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={5}
                    className="py-8 text-center text-[var(--muted)]"
                  >
                    No audit log entries match the active filters.
                  </TableCell>
                </TableRow>
              ) : (
                auditItems.map((entry) => (
                  <TableRow key={entry.id}>
                    <TableCell className="font-mono-tabular text-xs text-[var(--muted)]">
                      {new Date(entry.occurred_at).toLocaleString()}
                    </TableCell>
                    <TableCell className="text-xs">
                      <div className="flex items-center gap-1.5">
                        <Badge variant="secondary">{entry.actor_type}</Badge>
                        {entry.actor_id ? (
                          <span className="font-mono text-[11px] text-[var(--muted)]">
                            {entry.actor_id.slice(0, 8)}
                          </span>
                        ) : null}
                      </div>
                    </TableCell>
                    <TableCell>
                      <code className="rounded bg-[var(--surface-elevated)] px-1.5 py-0.5 font-mono text-xs text-[var(--foreground)]">
                        {entry.action}
                      </code>
                    </TableCell>
                    <TableCell className="text-xs">
                      <span className="text-[var(--muted)]">
                        {entry.resource_type}:{" "}
                      </span>
                      <span className="font-mono text-[var(--foreground)]">
                        {entry.resource_id.slice(0, 12)}
                      </span>
                    </TableCell>
                    <TableCell>
                      <StatusBadge status={entry.outcome} />
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>

          <div className="mt-4 flex items-center justify-between gap-2 border-t border-[var(--border-subtle)] pt-3">
            <span className="font-mono-tabular text-xs text-[var(--muted)]">
              Page {Math.floor(auditOffset / PAGE_SIZE) + 1} of{" "}
              {Math.max(1, Math.ceil(auditTotal / PAGE_SIZE))}
            </span>
            <div className="flex items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={auditOffset === 0}
                onClick={() =>
                  setAuditOffset((prev) => Math.max(0, prev - PAGE_SIZE))
                }
              >
                Previous
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={auditOffset + PAGE_SIZE >= auditTotal}
                onClick={() => setAuditOffset((prev) => prev + PAGE_SIZE)}
              >
                Next
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>
    </AppShell>
  );
}
