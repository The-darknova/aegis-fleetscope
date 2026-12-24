"use client";

import * as React from "react";
import { Controller, useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { CheckCircle2, Plus, ShieldAlert, XCircle } from "lucide-react";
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

  return (
    <AppShell
      title="Remediation Center"
      description="Human-approved, Ed25519-signed allowlisted remediation jobs with dry-run support."
      actions={
        canCreate ? (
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
                      <Select value={field.value} onValueChange={field.onChange}>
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
                    <p role="alert" className="text-xs text-[var(--destructive)]">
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
                      <Select value={field.value} onValueChange={field.onChange}>
                        <SelectTrigger id="rem-kind">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="builtin_fixer">
                            builtin_fixer
                          </SelectItem>
                          <SelectItem value="oscap_rule">oscap_rule</SelectItem>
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
                      className="text-xs text-[var(--destructive)]"
                    >
                      {createForm.formState.errors.target_ref.message}
                    </p>
                  ) : null}
                </div>

                <div className="flex items-center gap-2">
                  <input
                    id="rem-dry-run"
                    type="checkbox"
                    className="h-4 w-4"
                    {...createForm.register("dry_run")}
                  />
                  <Label htmlFor="rem-dry-run">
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
        ) : null
      }
    >
      {twoPersonEnabled ? (
        <Alert className="mb-6">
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
            <CardTitle>Remediation Queue & Executions</CardTitle>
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
                <SelectItem value="pending_approval">Pending Approval</SelectItem>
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
              Showing {remediationsQuery.data?.items.length ?? 0} of{" "}
              {remediationsQuery.data?.total ?? 0} remediation requests
            </TableCaption>
            <TableHeader>
              <TableRow>
                <TableHead>Target</TableHead>
                <TableHead>Mode</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Signing Key</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(remediationsQuery.data?.items ?? []).length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="text-center text-[var(--muted)]">
                    No remediation requests found.
                  </TableCell>
                </TableRow>
              ) : (
                (remediationsQuery.data?.items ?? []).map((item) => {
                  const isSelfRequest =
                    twoPersonEnabled && item.requested_by === currentUserId;
                  const isPending = item.status === "pending_approval";
                  return (
                    <TableRow key={item.id}>
                      <TableCell>
                        <div className="font-mono text-xs font-semibold">
                          {item.target_ref}
                        </div>
                        <div className="text-xs text-[var(--muted)]">
                          {item.kind} / agent {item.agent_id.slice(0, 8)}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant={item.dry_run ? "secondary" : "warning"}>
                          {item.dry_run ? "dry_run" : "apply"}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={item.status} />
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {item.signing_key_id ?? "--"}
                      </TableCell>
                      <TableCell className="text-xs text-[var(--muted)] tabular-nums">
                        {new Date(item.created_at).toLocaleString()}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex flex-wrap justify-end gap-1.5">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => setInspectTarget(item)}
                          >
                            Inspect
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
                <p role="alert" className="text-xs text-[var(--destructive)]">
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
        <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>Remediation Execution Detail</DialogTitle>
            <DialogDescription>
              Request {inspectTarget?.id}
            </DialogDescription>
          </DialogHeader>
          {inspectTarget ? (
            <div className="space-y-4 text-xs">
              <div className="grid gap-2 rounded-md border border-[var(--border-subtle)] p-3 sm:grid-cols-2">
                <div>
                  <span className="text-[var(--muted)]">Nonce: </span>
                  <span className="font-mono">{inspectTarget.nonce}</span>
                </div>
                <div>
                  <span className="text-[var(--muted)]">Expires: </span>
                  <span className="tabular-nums">
                    {new Date(inspectTarget.expires_at).toLocaleString()}
                  </span>
                </div>
                <div>
                  <span className="text-[var(--muted)]">Signing Key ID: </span>
                  <span className="font-mono">
                    {inspectTarget.signing_key_id ?? "Unsigned"}
                  </span>
                </div>
                <div>
                  <span className="text-[var(--muted)]">Rejection Reason: </span>
                  <span>{inspectTarget.rejection_reason ?? "None"}</span>
                </div>
              </div>

              <div>
                <h3 className="mb-2 font-semibold uppercase tracking-wide text-[var(--muted)]">
                  Execution Records
                </h3>
                {(inspectTarget.executions ?? []).length === 0 ? (
                  <p className="text-sm text-[var(--muted)]">
                    No execution results reported yet.
                  </p>
                ) : (
                  <div className="space-y-3">
                    {(inspectTarget.executions ?? []).map((exec) => (
                      <div
                        key={exec.id}
                        className="rounded-md border border-[var(--border)] p-3 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex gap-2">
                            <StatusBadge
                              status={exec.exit_code === 0 ? "success" : "failed"}
                            />
                            <Badge variant="outline">
                              exit {exec.exit_code}
                            </Badge>
                            <Badge variant="secondary">
                              {exec.changed ? "changed" : "no-op"}
                            </Badge>
                          </div>
                          <span className="text-[var(--muted)] tabular-nums">
                            {new Date(exec.completed_at).toLocaleString()}
                          </span>
                        </div>
                        <div>
                          <span className="text-[var(--muted)]">Output SHA-256: </span>
                          <span className="font-mono break-all">
                            {exec.output_sha256}
                          </span>
                        </div>
                        <pre className="max-h-48 overflow-auto rounded bg-[var(--surface-elevated)] p-2 font-mono text-xs whitespace-pre-wrap">
                          {exec.output_summary || "(empty output)"}
                        </pre>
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
