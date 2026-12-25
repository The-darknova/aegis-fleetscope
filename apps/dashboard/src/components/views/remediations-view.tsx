"use client";

import * as React from "react";
import { Controller, useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import {
  CheckCircle2,
  Eye,
  KeyRound,
  Lock,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
} from "lucide-react";
import {
  useAgents,
  useApproveRemediationMutation,
  useCreateRemediationMutation,
  useOrgCurrent,
  useRejectRemediationMutation,
  useRemediations,
  type AegisSchemas,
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
  createRemediationSchema,
  rejectRemediationSchema,
  type CreateRemediationFormValues,
  type RejectRemediationFormValues,
} from "@/lib/schemas";

function renderDiffLines(output: string) {
  const lines = (output || "(empty output)").split("\n");
  return lines.map((line, index) => {
    let lineClass = "text-[var(--foreground)]";
    if (line.startsWith("+") && !line.startsWith("+++")) {
      lineClass = "bg-[var(--success-soft)] text-[var(--success-text)]";
    } else if (line.startsWith("-") && !line.startsWith("---")) {
      lineClass = "bg-[var(--destructive-soft)] text-[var(--destructive-text)]";
    } else if (line.startsWith("@@")) {
      lineClass = "text-[var(--info-text)]";
    }
    return (
      <div key={`${index}-${line.slice(0, 16)}`} className={`px-2 py-0.5 ${lineClass}`}>
        {line || " "}
      </div>
    );
  });
}

export function RemediationsView() {
  const { client, hasRole, user, session, isAuthenticated } = useAppSession();
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [createOpen, setCreateOpen] = React.useState(false);
  const [rejectTargetId, setRejectTargetId] = React.useState<string | null>(
    null,
  );
  const [inspectTarget, setInspectTarget] = React.useState<
    AegisSchemas["RemediationRequestResponse"] | null
  >(null);
  const [feedback, setFeedback] = React.useState<{
    kind: "success" | "error";
    message: string;
  } | null>(null);

  const canCreate = hasRole("operator");
  const canApproveOrReject = hasRole("admin");
  const currentUserId = user?.user_id ?? session?.user_id ?? "";

  const orgQuery = useOrgCurrent(client, { enabled: isAuthenticated });
  const agentsQuery = useAgents(
    client,
    { limit: 100, offset: 0 },
    { enabled: isAuthenticated },
  );
  const remediationsQuery = useRemediations(
    client,
    {
      status: statusFilter === "all" ? undefined : statusFilter,
      limit: 50,
      offset: 0,
    },
    { enabled: isAuthenticated },
  );

  const createForm = useForm<CreateRemediationFormValues>({
    resolver: zodResolver(createRemediationSchema),
    defaultValues: {
      agent_id: "",
      kind: "builtin_fixer",
      target_ref: "",
      dry_run: true,
    },
  });

  const rejectForm = useForm<RejectRemediationFormValues>({
    resolver: zodResolver(rejectRemediationSchema),
    defaultValues: { reason: "" },
  });

  const createMutation = useCreateRemediationMutation(client, {
    onSuccess: (req) => {
      setFeedback({
        kind: "success",
        message: `Remediation request ${req.id.slice(0, 8)} created.`,
      });
      setCreateOpen(false);
      createForm.reset({
        agent_id: "",
        kind: "builtin_fixer",
        target_ref: "",
        dry_run: true,
      });
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const approveMutation = useApproveRemediationMutation(client, {
    onSuccess: (req) => {
      setFeedback({
        kind: "success",
        message: `Approved and Ed25519-signed request ${req.id.slice(0, 8)} (kid: ${req.signing_key_id ?? "active"}).`,
      });
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const rejectMutation = useRejectRemediationMutation(client, {
    onSuccess: (req) => {
      setFeedback({
        kind: "success",
        message: `Rejected request ${req.id.slice(0, 8)}.`,
      });
      setRejectTargetId(null);
      rejectForm.reset();
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const twoPersonEnabled =
    orgQuery.data?.require_two_person_remediation ?? true;

  const items = remediationsQuery.data?.items ?? [];
  const totalCount = remediationsQuery.data?.total ?? 0;
  const pendingCount = items.filter(
    (item) => item.status === "pending_approval",
  ).length;
  const signedCount = items.filter((item) => Boolean(item.signing_key_id)).length;
  const dryRunCount = items.filter((item) => item.dry_run).length;

  return (
    <AppShell
      title="Remediation Center"
      description="Human-approved, Ed25519-signed allowlisted remediation jobs with dry-run support."
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="success" className="hidden sm:inline-flex">
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            <span>No-Shell Executor</span>
          </Badge>
          {canCreate ? (
            <Dialog open={createOpen} onOpenChange={setCreateOpen}>
              <DialogTrigger asChild>
                <Button>
                  <Plus className="h-4 w-4" aria-hidden="true" />
                  <span>New Remediation Request</span>
                </Button>
              </DialogTrigger>
              <DialogContent>
                <DialogHeader>
                  <DialogTitle>Create Remediation Request</DialogTitle>
                  <DialogDescription>
                    Select an agent, allowlisted fixer or OpenSCAP rule, and dry-run mode.
                  </DialogDescription>
                </DialogHeader>
                <form
                  onSubmit={createForm.handleSubmit((values) =>
                    createMutation.mutate(values),
                  )}
                  className="space-y-4"
                >
                  <div className="space-y-1.5">
                    <Label htmlFor="rem-agent">
                      Agent <span aria-hidden="true">*</span>
                    </Label>
                    <Controller
                      control={createForm.control}
                      name="agent_id"
                      render={({ field }) => (
                        <Select
                          value={field.value}
                          onValueChange={field.onChange}
                        >
                          <SelectTrigger id="rem-agent">
                            <SelectValue placeholder="Select target agent" />
                          </SelectTrigger>
                          <SelectContent>
                            {(agentsQuery.data?.items ?? []).map((agent) => (
                              <SelectItem key={agent.id} value={agent.id}>
                                {agent.hostname} ({agent.status})
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      )}
                    />
                    {createForm.formState.errors.agent_id ? (
                      <p
                        role="alert"
                        className="text-xs text-[var(--destructive-text)]"
                      >
                        {createForm.formState.errors.agent_id.message}
                      </p>
                    ) : null}
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="rem-kind">Kind</Label>
                    <Controller
                      control={createForm.control}
                      name="kind"
                      render={({ field }) => (
                        <Select
                          value={field.value}
                          onValueChange={field.onChange}
                        >
                          <SelectTrigger id="rem-kind">
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="builtin_fixer">
                              builtin_fixer
                            </SelectItem>
                            <SelectItem value="oscap_rule">
                              oscap_rule
                            </SelectItem>
                          </SelectContent>
                        </Select>
                      )}
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="rem-target">
                      Target Reference <span aria-hidden="true">*</span>
                    </Label>
                    <Input
                      id="rem-target"
                      className="font-mono text-xs"
                      aria-required="true"
                      aria-invalid={!!createForm.formState.errors.target_ref}
                      aria-describedby={
                        createForm.formState.errors.target_ref
                          ? "rem-target-error"
                          : undefined
                      }
                      placeholder="sysctl.net_ipv4_ip_forward_disable"
                      {...createForm.register("target_ref")}
                    />
                    {createForm.formState.errors.target_ref ? (
                      <p
                        id="rem-target-error"
                        role="alert"
                        className="text-xs text-[var(--destructive-text)]"
                      >
                        {createForm.formState.errors.target_ref.message}
                      </p>
                    ) : null}
                  </div>

                  <div className="flex items-center gap-2.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-elevated)] px-3 py-2.5">
                    <input
                      id="rem-dry-run"
                      type="checkbox"
                      className="h-4 w-4 accent-[var(--ember)]"
                      {...createForm.register("dry_run")}
                    />
                    <Label htmlFor="rem-dry-run" className="cursor-pointer">
                      Execute in dry-run verification mode
                    </Label>
                  </div>

                  <DialogFooter>
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => setCreateOpen(false)}
                    >
                      Cancel
                    </Button>
                    <Button type="submit" disabled={createMutation.isPending}>
                      {createMutation.isPending
                        ? "Creating..."
                        : "Create Request"}
                    </Button>
                  </DialogFooter>
                </form>
              </DialogContent>
            </Dialog>
          ) : null}
        </div>
      }
    >
      {/* Queue Summary Strip */}
      <div className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[var(--muted)]">
              Awaiting Approval
            </span>
            <ShieldAlert
              className="h-4 w-4 text-[var(--ember)]"
              aria-hidden="true"
            />
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono-tabular text-2xl font-bold text-[var(--foreground)]">
              {pendingCount}
            </span>
            <Badge variant={pendingCount > 0 ? "ember" : "secondary"}>
              Queue
            </Badge>
          </div>
          <p className="mt-1 text-xs text-[var(--muted)]">
            {totalCount} total requests tracked
          </p>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[var(--muted)]">
              Ed25519 Signed
            </span>
            <KeyRound
              className="h-4 w-4 text-[var(--success)]"
              aria-hidden="true"
            />
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono-tabular text-2xl font-bold text-[var(--foreground)]">
              {signedCount}
            </span>
            <Badge variant="success">Verified</Badge>
          </div>
          <p className="mt-1 text-xs text-[var(--muted)]">
            Canonical payload signatures
          </p>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[var(--muted)]">
              Dry-Run Verification
            </span>
            <Terminal
              className="h-4 w-4 text-[var(--info)]"
              aria-hidden="true"
            />
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono-tabular text-2xl font-bold text-[var(--foreground)]">
              {dryRunCount}
            </span>
            <Badge variant="info">Safe Preview</Badge>
          </div>
          <p className="mt-1 text-xs text-[var(--muted)]">
            {items.length - dryRunCount} live apply requests
          </p>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[var(--muted)]">
              Governance Control
            </span>
            <Lock className="h-4 w-4 text-[var(--muted)]" aria-hidden="true" />
          </div>
          <div className="mt-2 flex items-center gap-2">
            <Badge variant={twoPersonEnabled ? "success" : "warning"}>
              {twoPersonEnabled ? "2-Person Enforced" : "Single Approver"}
            </Badge>
          </div>
          <p className="mt-2 text-xs text-[var(--muted)]">
            Append-only audit trail active
          </p>
        </Card>
      </div>

      {twoPersonEnabled ? (
        <Alert variant="ember" className="mb-6">
          <AlertTitle className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4" aria-hidden="true" />
            <span>Two-Person Approval Policy Active</span>
          </AlertTitle>
          <AlertDescription>
            Requesters cannot approve their own remediation requests. An independent admin or owner must review and sign.
          </AlertDescription>
        </Alert>
      ) : null}

      {feedback ? (
        <Alert
          variant={feedback.kind === "error" ? "destructive" : "success"}
          className="mb-6"
        >
          <AlertTitle>
            {feedback.kind === "error" ? "Action failed" : "Updated"}
          </AlertTitle>
          <AlertDescription>{feedback.message}</AlertDescription>
        </Alert>
      ) : null}

      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="flex items-center gap-2">
              <span>Remediation Queue &amp; Executions</span>
              <Badge variant="mono">{totalCount}</Badge>
            </CardTitle>
            <CardDescription>
              All approvals sign canonical payloads with Ed25519 and write append-only audit logs.
            </CardDescription>
          </div>
          <div className="w-full sm:w-52">
            <Label htmlFor="rem-status-filter" className="visually-hidden">
              Filter by status
            </Label>
            <Select value={statusFilter} onValueChange={setStatusFilter}>
              <SelectTrigger id="rem-status-filter">
                <SelectValue placeholder="All statuses" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All statuses</SelectItem>
                <SelectItem value="pending_approval">
                  Pending Approval
                </SelectItem>
                <SelectItem value="approved">Approved</SelectItem>
                <SelectItem value="executed">Executed</SelectItem>
                <SelectItem value="rejected">Rejected</SelectItem>
                <SelectItem value="failed">Failed</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardHeader>
        <CardContent>
          <Table>
            <TableCaption>
              Showing {items.length} of {totalCount} remediation requests
            </TableCaption>
            <TableHeader>
              <TableRow>
                <TableHead>Target</TableHead>
                <TableHead>Mode</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Ed25519 Signature</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={6}
                    className="py-8 text-center text-[var(--muted)]"
                  >
                    No remediation requests found.
                  </TableCell>
                </TableRow>
              ) : (
                items.map((item) => {
                  const isSelfRequest =
                    twoPersonEnabled && item.requested_by === currentUserId;
                  const isPending = item.status === "pending_approval";
                  return (
                    <TableRow key={item.id}>
                      <TableCell>
                        <div className="font-mono text-xs font-semibold text-[var(--foreground)]">
                          {item.target_ref}
                        </div>
                        <div className="mt-1 flex items-center gap-1.5 text-xs text-[var(--muted)]">
                          <Badge variant="mono">{item.kind}</Badge>
                          <span className="font-mono text-[11px]">
                            agent {item.agent_id.slice(0, 8)}
                          </span>
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant={item.dry_run ? "info" : "ember"}>
                          {item.dry_run ? "dry_run" : "apply"}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={item.status} />
                      </TableCell>
                      <TableCell>
                        {item.signing_key_id ? (
                          <div className="flex flex-col items-start gap-1">
                            <Badge variant="success">
                              <ShieldCheck
                                className="h-3 w-3"
                                aria-hidden="true"
                              />
                              <span>Ed25519 Signed</span>
                            </Badge>
                            <span className="font-mono text-[11px] text-[var(--muted)]">
                              kid: {item.signing_key_id}
                            </span>
                          </div>
                        ) : (
                          <Badge variant="secondary">Unsigned</Badge>
                        )}
                      </TableCell>
                      <TableCell className="font-mono-tabular text-xs text-[var(--muted)]">
                        {new Date(item.created_at).toLocaleString()}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex flex-wrap justify-end gap-1.5">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => setInspectTarget(item)}
                          >
                            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Inspect</span>
                          </Button>
                          {canApproveOrReject && isPending ? (
                            <>
                              <Button
                                size="sm"
                                disabled={
                                  isSelfRequest || approveMutation.isPending
                                }
                                title={
                                  isSelfRequest
                                    ? "Two-person review enabled: requester cannot self-approve"
                                    : "Approve and sign with Ed25519"
                                }
                                onClick={() =>
                                  approveMutation.mutate({
                                    id: item.id,
                                    body: { ttl_minutes: 15 },
                                  })
                                }
                              >
                                <CheckCircle2
                                  className="h-3.5 w-3.5"
                                  aria-hidden="true"
                                />
                                <span>
                                  {isSelfRequest ? "2-Person Lock" : "Approve"}
                                </span>
                              </Button>
                              <Button
                                size="sm"
                                variant="destructive"
                                onClick={() => setRejectTargetId(item.id)}
                              >
                                <XCircle
                                  className="h-3.5 w-3.5"
                                  aria-hidden="true"
                                />
                                <span>Reject</span>
                              </Button>
                            </>
                          ) : null}
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Dialog
        open={Boolean(rejectTargetId)}
        onOpenChange={(open) => !open && setRejectTargetId(null)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Reject Remediation Request</DialogTitle>
            <DialogDescription>
              Provide an audit-logged reason for denying this remediation.
            </DialogDescription>
          </DialogHeader>
          <form
            onSubmit={rejectForm.handleSubmit((values) => {
              if (!rejectTargetId) return;
              rejectMutation.mutate({
                id: rejectTargetId,
                body: { reason: values.reason },
              });
            })}
            className="space-y-4"
          >
            <div className="space-y-1.5">
              <Label htmlFor="reject-reason">
                Reason <span aria-hidden="true">*</span>
              </Label>
              <Input
                id="reject-reason"
                aria-required="true"
                aria-invalid={!!rejectForm.formState.errors.reason}
                placeholder="Wait for maintenance window"
                {...rejectForm.register("reason")}
              />
              {rejectForm.formState.errors.reason ? (
                <p
                  role="alert"
                  className="text-xs text-[var(--destructive-text)]"
                >
                  {rejectForm.formState.errors.reason.message}
                </p>
              ) : null}
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setRejectTargetId(null)}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="destructive"
                disabled={rejectMutation.isPending}
              >
                Confirm Reject
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog
        open={Boolean(inspectTarget)}
        onOpenChange={(open) => !open && setInspectTarget(null)}
      >
        <DialogContent className="max-h-[85vh] max-w-2xl overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <span>Remediation Execution Detail</span>
              {inspectTarget ? (
                <Badge variant={inspectTarget.dry_run ? "info" : "ember"}>
                  {inspectTarget.dry_run ? "dry_run" : "apply"}
                </Badge>
              ) : null}
            </DialogTitle>
            <DialogDescription className="font-mono text-xs">
              Request {inspectTarget?.id}
            </DialogDescription>
          </DialogHeader>
          {inspectTarget ? (
            <div className="space-y-4 text-xs">
              <div className="grid gap-3 rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-elevated)] p-3.5 sm:grid-cols-2">
                <div>
                  <div className="text-[11px] text-[var(--muted)]">
                    Target Reference
                  </div>
                  <div className="mt-0.5 font-mono font-semibold text-[var(--foreground)]">
                    {inspectTarget.target_ref}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-[var(--muted)]">
                    Ed25519 Signing Key ID
                  </div>
                  <div className="mt-0.5 flex items-center gap-1.5">
                    {inspectTarget.signing_key_id ? (
                      <Badge variant="success">
                        <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                        <span className="font-mono">
                          {inspectTarget.signing_key_id}
                        </span>
                      </Badge>
                    ) : (
                      <Badge variant="secondary">Unsigned</Badge>
                    )}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-[var(--muted)]">Nonce</div>
                  <div className="mt-0.5 break-all font-mono text-[var(--foreground)]">
                    {inspectTarget.nonce}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-[var(--muted)]">Expires</div>
                  <div className="mt-0.5 font-mono-tabular text-[var(--foreground)]">
                    {new Date(inspectTarget.expires_at).toLocaleString()}
                  </div>
                </div>
                {inspectTarget.rejection_reason ? (
                  <div className="sm:col-span-2">
                    <div className="text-[11px] text-[var(--destructive-text)]">
                      Rejection Reason
                    </div>
                    <div className="mt-0.5 text-[var(--foreground)]">
                      {inspectTarget.rejection_reason}
                    </div>
                  </div>
                ) : null}
              </div>

              <div>
                <div className="mb-2 flex items-center justify-between">
                  <h3 className="flex items-center gap-1.5 font-semibold uppercase tracking-wide text-[var(--muted)]">
                    <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Dry-Run Plan &amp; Execution Records</span>
                  </h3>
                  <Badge variant="mono">
                    {(inspectTarget.executions ?? []).length} runs
                  </Badge>
                </div>
                {(inspectTarget.executions ?? []).length === 0 ? (
                  <div className="rounded-lg border border-dashed border-[var(--border)] bg-[var(--input-bg)] p-4 text-center text-sm text-[var(--muted)]">
                    No execution results reported yet.
                  </div>
                ) : (
                  <div className="space-y-3">
                    {(inspectTarget.executions ?? []).map((exec) => (
                      <div
                        key={exec.id}
                        className="space-y-2.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] p-3"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <StatusBadge
                              status={
                                exec.exit_code === 0 ? "success" : "failed"
                              }
                            />
                            <Badge variant="mono">exit {exec.exit_code}</Badge>
                            <Badge
                              variant={exec.changed ? "ember" : "secondary"}
                            >
                              {exec.changed ? "changed" : "no-op"}
                            </Badge>
                          </div>
                          <span className="font-mono-tabular text-[var(--muted)]">
                            {new Date(exec.completed_at).toLocaleString()}
                          </span>
                        </div>
                        <div className="rounded border border-[var(--border-subtle)] bg-[var(--surface-elevated)] px-2.5 py-1.5">
                          <span className="text-[var(--muted)]">
                            Output SHA-256:{" "}
                          </span>
                          <span className="break-all font-mono text-[var(--foreground)]">
                            {exec.output_sha256}
                          </span>
                        </div>
                        <div className="max-h-56 overflow-auto rounded-lg border border-[var(--border)] bg-[var(--input-bg)] py-2 font-mono text-xs leading-relaxed">
                          {renderDiffLines(exec.output_summary)}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ) : null}
        </DialogContent>
      </Dialog>
    </AppShell>
  );
}
