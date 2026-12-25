"use client";

import * as React from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import {
  Ban,
  Eye,
  FolderPlus,
  Lock,
  Search,
  Server,
  Trash2,
} from "lucide-react";
import {
  useAgentDetail,
  useAgents,
  useCreateHostGroupMutation,
  useDeleteHostGroupMutation,
  useHostGroups,
  useReassignAgentHostGroupMutation,
  useRevokeAgentMutation,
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
  createHostGroupSchema,
  revokeAgentSchema,
  type CreateHostGroupFormValues,
  type RevokeAgentFormValues,
} from "@/lib/schemas";
import { cn } from "@/lib/utils";

const SCORE_TARGET = 90;

export function InventoryView() {
  const { client, hasRole, isAuthenticated } = useAppSession();
  const [search, setSearch] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [groupFilter, setGroupFilter] = React.useState("all");
  const [selectedAgentId, setSelectedAgentId] = React.useState<string | null>(
    null,
  );
  const [revokeTargetId, setRevokeTargetId] = React.useState<string | null>(
    null,
  );
  const [createGroupOpen, setCreateGroupOpen] = React.useState(false);
  const [feedback, setFeedback] = React.useState<{
    kind: "success" | "error";
    message: string;
  } | null>(null);

  const canManageGroupsAndRevoke = hasRole("admin");
  const canReassignGroup = hasRole("operator");

  const hostGroupsQuery = useHostGroups(client, { enabled: isAuthenticated });
  const agentsQuery = useAgents(
    client,
    {
      search: search.trim() || undefined,
      status: statusFilter === "all" ? undefined : statusFilter,
      host_group_id: groupFilter === "all" ? undefined : groupFilter,
      limit: 50,
      offset: 0,
    },
    { enabled: isAuthenticated },
  );

  const agentDetailQuery = useAgentDetail(client, selectedAgentId ?? "", {
    enabled: isAuthenticated && Boolean(selectedAgentId),
  });

  const groupForm = useForm<CreateHostGroupFormValues>({
    resolver: zodResolver(createHostGroupSchema),
    defaultValues: { name: "", description: "" },
  });

  const revokeForm = useForm<RevokeAgentFormValues>({
    resolver: zodResolver(revokeAgentSchema),
    defaultValues: { reason: "" },
  });

  const createGroupMutation = useCreateHostGroupMutation(client, {
    onSuccess: (hg) => {
      setFeedback({
        kind: "success",
        message: `Host group "${hg.name}" created.`,
      });
      setCreateGroupOpen(false);
      groupForm.reset();
    },
    onError: (err) =>
      setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const deleteGroupMutation = useDeleteHostGroupMutation(client, {
    onSuccess: () => {
      setFeedback({ kind: "success", message: "Host group deleted." });
    },
    onError: (err) =>
      setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const reassignMutation = useReassignAgentHostGroupMutation(client, {
    onSuccess: () => {
      setFeedback({ kind: "success", message: "Agent host group updated." });
    },
    onError: (err) =>
      setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const revokeMutation = useRevokeAgentMutation(client, {
    onSuccess: () => {
      setFeedback({
        kind: "success",
        message: "Agent mTLS certificate revoked and stream terminated.",
      });
      setRevokeTargetId(null);
      revokeForm.reset();
    },
    onError: (err) =>
      setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const hostGroups = hostGroupsQuery.data?.items ?? [];
  const visibleAgents = agentsQuery.data?.items ?? [];
  const totalAgents = agentsQuery.data?.total ?? visibleAgents.length;
  const onlineCount = visibleAgents.filter((a) => a.status === "online").length;
  const offlineCount = visibleAgents.filter(
    (a) => a.status === "offline",
  ).length;
  const revokedCount = visibleAgents.filter(
    (a) => a.status === "revoked",
  ).length;

  const hostGroupName = (id?: string | null) =>
    hostGroups.find((g) => g.id === id)?.name ?? "Unassigned";

  const statusPills = [
    { key: "all", label: "All Hosts", count: totalAgents, badgeVariant: "mono" as const },
    { key: "online", label: "Online", count: onlineCount, badgeVariant: "success" as const },
    { key: "offline", label: "Offline", count: offlineCount, badgeVariant: "warning" as const },
    { key: "revoked", label: "Revoked", count: revokedCount, badgeVariant: "destructive" as const },
  ];

  return (
    <AppShell
      title="Inventory & Host Groups"
      description="Manage enrolled agents, inspect mTLS certificates, and organize host groups."
      actions={
        canManageGroupsAndRevoke ? (
          <Dialog open={createGroupOpen} onOpenChange={setCreateGroupOpen}>
            <DialogTrigger asChild>
              <Button>
                <FolderPlus className="h-4 w-4" aria-hidden="true" />
                <span>New Host Group</span>
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Create Host Group</DialogTitle>
                <DialogDescription>
                  Group endpoints for RBAC scoping and policy targeting.
                </DialogDescription>
              </DialogHeader>
              <form
                onSubmit={groupForm.handleSubmit((values) =>
                  createGroupMutation.mutate({
                    name: values.name,
                    description: values.description ?? "",
                  }),
                )}
                className="space-y-4"
              >
                <div className="space-y-1.5">
                  <Label htmlFor="hg-name">
                    Name <span aria-hidden="true">*</span>
                  </Label>
                  <Input
                    id="hg-name"
                    aria-required="true"
                    aria-invalid={!!groupForm.formState.errors.name}
                    aria-describedby={
                      groupForm.formState.errors.name
                        ? "hg-name-error"
                        : undefined
                    }
                    placeholder="production-web"
                    {...groupForm.register("name")}
                  />
                  {groupForm.formState.errors.name ? (
                    <p
                      id="hg-name-error"
                      role="alert"
                      className="text-xs text-[var(--destructive-text)]"
                    >
                      {groupForm.formState.errors.name.message}
                    </p>
                  ) : null}
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="hg-desc">Description</Label>
                  <Input
                    id="hg-desc"
                    placeholder="Customer-facing Linux web servers"
                    {...groupForm.register("description")}
                  />
                </div>
                <DialogFooter>
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => setCreateGroupOpen(false)}
                  >
                    Cancel
                  </Button>
                  <Button
                    type="submit"
                    disabled={createGroupMutation.isPending}
                  >
                    {createGroupMutation.isPending
                      ? "Creating..."
                      : "Create Group"}
                  </Button>
                </DialogFooter>
              </form>
            </DialogContent>
          </Dialog>
        ) : null
      }
    >
      {feedback ? (
        <Alert
          variant={feedback.kind === "error" ? "destructive" : "success"}
          className="mb-6"
        >
          <AlertTitle>
            {feedback.kind === "error" ? "Operation failed" : "Updated"}
          </AlertTitle>
          <AlertDescription>{feedback.message}</AlertDescription>
        </Alert>
      ) : null}

      {/* Quick Status Pill Strip */}
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          {statusPills.map((pill) => {
            const active = statusFilter === pill.key;
            return (
              <button
                key={pill.key}
                type="button"
                onClick={() => setStatusFilter(pill.key)}
                className={cn(
                  "inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer",
                  active
                    ? "border-[var(--ember-border)] bg-[var(--ember-soft)] text-[var(--foreground)]"
                    : "border-[var(--border)] bg-[var(--surface)] text-[var(--muted)] hover:border-[var(--border-strong)] hover:text-[var(--foreground)]",
                )}
              >
                <span>{pill.label}</span>
                <Badge variant={pill.badgeVariant} className="px-1.5 py-0 text-[10px]">
                  {pill.count}
                </Badge>
              </button>
            );
          })}
        </div>

        <Badge variant="info" className="font-mono text-[11px]">
          <Lock className="h-3 w-3" aria-hidden="true" />
          <span>TLS 1.3 mTLS Enforced</span>
        </Badge>
      </div>

      <div className="grid gap-6 lg:grid-cols-4">
        <Card className="lg:col-span-1">
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle>Host Groups</CardTitle>
              <Badge variant="mono">{hostGroups.length}</Badge>
            </div>
            <CardDescription>
              Scope agents for RBAC and benchmark policies.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {hostGroups.length === 0 ? (
              <div className="rounded-lg border border-dashed border-[var(--border)] bg-[var(--surface-elevated)]/40 p-4 text-center text-xs text-[var(--muted)]">
                No host groups configured yet.
              </div>
            ) : (
              <ul className="space-y-2">
                {hostGroups.map((hg) => {
                  const isSelected = groupFilter === hg.id;
                  return (
                    <li
                      key={hg.id}
                      className={cn(
                        "flex items-center justify-between gap-2 rounded-lg border p-2.5 text-sm transition-colors",
                        isSelected
                          ? "ember-active-glow"
                          : "border-[var(--border-subtle)] bg-[var(--surface-elevated)]/40 hover:border-[var(--border-strong)]",
                      )}
                    >
                      <button
                        type="button"
                        onClick={() =>
                          setGroupFilter(isSelected ? "all" : hg.id)
                        }
                        className="min-w-0 flex-1 text-left cursor-pointer"
                      >
                        <p className="truncate font-medium text-[var(--foreground)]">
                          {hg.name}
                        </p>
                        {hg.description ? (
                          <p className="truncate text-xs text-[var(--muted)]">
                            {hg.description}
                          </p>
                        ) : null}
                      </button>
                      {canManageGroupsAndRevoke ? (
                        <Button
                          variant="ghost"
                          size="icon"
                          aria-label={`Delete host group ${hg.name}`}
                          onClick={() => deleteGroupMutation.mutate(hg.id)}
                        >
                          <Trash2
                            className="h-4 w-4 text-[var(--destructive)]"
                            aria-hidden="true"
                          />
                        </Button>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card className="lg:col-span-3">
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <CardTitle className="flex items-center gap-2">
                  <Server
                    className="h-4 w-4 text-[var(--ember)]"
                    aria-hidden="true"
                  />
                  <span>Fleet Agents</span>
                </CardTitle>
                <CardDescription>
                  Search and filter enrolled Linux hosts and Kubernetes targets.
                </CardDescription>
              </div>
              <Badge variant="mono">
                {visibleAgents.length} / {totalAgents}
              </Badge>
            </div>

            <div className="mt-3 grid gap-3 sm:grid-cols-3">
              <div className="relative">
                <Label htmlFor="agent-search" className="visually-hidden">
                  Search hostname
                </Label>
                <Search
                  className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--muted)]"
                  aria-hidden="true"
                />
                <Input
                  id="agent-search"
                  type="search"
                  className="pl-9"
                  placeholder="Search hostname..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>

              <div>
                <Label htmlFor="agent-status-filter" className="visually-hidden">
                  Filter by status
                </Label>
                <Select value={statusFilter} onValueChange={setStatusFilter}>
                  <SelectTrigger id="agent-status-filter">
                    <SelectValue placeholder="All statuses" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All statuses</SelectItem>
                    <SelectItem value="online">Online</SelectItem>
                    <SelectItem value="offline">Offline</SelectItem>
                    <SelectItem value="revoked">Revoked</SelectItem>
                    <SelectItem value="enrolling">Enrolling</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div>
                <Label htmlFor="agent-group-filter" className="visually-hidden">
                  Filter by host group
                </Label>
                <Select value={groupFilter} onValueChange={setGroupFilter}>
                  <SelectTrigger id="agent-group-filter">
                    <SelectValue placeholder="All host groups" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All host groups</SelectItem>
                    {hostGroups.map((hg) => (
                      <SelectItem key={hg.id} value={hg.id}>
                        {hg.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
          </CardHeader>
          <CardContent>
            <Table>
              <TableCaption>
                Showing {visibleAgents.length} of {totalAgents} agents
              </TableCaption>
              <TableHeader>
                <TableRow>
                  <TableHead>Hostname</TableHead>
                  <TableHead>Platform &amp; mTLS</TableHead>
                  <TableHead>Host Group</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="min-w-[160px]">
                    Compliance (Target {SCORE_TARGET}%)
                  </TableHead>
                  <TableHead>Crit / High</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {visibleAgents.length === 0 ? (
                  <TableRow>
                    <TableCell
                      colSpan={7}
                      className="text-center text-[var(--muted)]"
                    >
                      No matching agents found.
                    </TableCell>
                  </TableRow>
                ) : (
                  visibleAgents.map((agent) => {
                    const score =
                      typeof agent.compliance_score === "number"
                        ? agent.compliance_score
                        : null;
                    const barColor =
                      score === null
                        ? "var(--muted)"
                        : score >= SCORE_TARGET
                          ? "var(--success)"
                          : score >= 75
                            ? "var(--ember)"
                            : "var(--destructive)";

                    return (
                      <TableRow key={agent.id}>
                        <TableCell>
                          <div className="font-mono text-xs font-semibold text-[var(--foreground)]">
                            {agent.hostname}
                          </div>
                          <div className="font-mono-tabular text-[11px] text-[var(--muted)]">
                            {agent.id.slice(0, 8)}
                          </div>
                        </TableCell>
                        <TableCell className="text-xs">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-medium text-[var(--foreground)]">
                              {agent.os_name} {agent.os_version}
                            </span>
                            {agent.status !== "revoked" ? (
                              <Badge
                                variant="info"
                                className="px-1.5 py-0 font-mono text-[10px]"
                              >
                                mTLS
                              </Badge>
                            ) : null}
                          </div>
                          <div className="mt-0.5 font-mono text-[11px] text-[var(--muted)]">
                            {agent.arch} / v{agent.agent_version}
                          </div>
                        </TableCell>
                        <TableCell className="text-xs">
                          <Badge variant="secondary">
                            {hostGroupName(agent.host_group_id)}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <StatusBadge status={agent.status} />
                        </TableCell>
                        <TableCell>
                          {score !== null ? (
                            <div className="flex items-center gap-2.5">
                              <div
                                className="threshold-track h-1.5 flex-1"
                                aria-hidden="true"
                              >
                                <div
                                  className="threshold-fill"
                                  style={{
                                    width: `${Math.max(0, Math.min(100, score))}%`,
                                    backgroundColor: barColor,
                                  }}
                                />
                                <div
                                  className="threshold-tick"
                                  style={{ left: `${SCORE_TARGET}%` }}
                                />
                              </div>
                              <span className="font-mono-tabular text-xs font-semibold">
                                {score.toFixed(1)}%
                              </span>
                            </div>
                          ) : (
                            <span className="font-mono text-xs text-[var(--muted)]">
                              --
                            </span>
                          )}
                        </TableCell>
                        <TableCell className="font-mono-tabular text-xs">
                          <span
                            className={
                              agent.vuln_critical_count > 0
                                ? "font-semibold text-[var(--destructive-text)]"
                                : "text-[var(--muted)]"
                            }
                          >
                            {agent.vuln_critical_count}
                          </span>
                          <span className="mx-1 text-[var(--muted)]">/</span>
                          <span
                            className={
                              agent.vuln_high_count > 0
                                ? "font-semibold text-[var(--ember-text)]"
                                : "text-[var(--muted)]"
                            }
                          >
                            {agent.vuln_high_count}
                          </span>
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex justify-end gap-1.5">
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => setSelectedAgentId(agent.id)}
                            >
                              <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>Inspect</span>
                            </Button>
                            {canManageGroupsAndRevoke &&
                            agent.status !== "revoked" ? (
                              <Button
                                size="sm"
                                variant="destructive"
                                onClick={() => setRevokeTargetId(agent.id)}
                              >
                                <Ban
                                  className="h-3.5 w-3.5"
                                  aria-hidden="true"
                                />
                                <span>Revoke</span>
                              </Button>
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
      </div>

      <Dialog
        open={Boolean(selectedAgentId)}
        onOpenChange={(open) => !open && setSelectedAgentId(null)}
      >
        <DialogContent className="max-h-[85vh] max-w-2xl overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="font-mono text-base">
              Agent Detail:{" "}
              {agentDetailQuery.data?.agent.hostname ?? selectedAgentId}
            </DialogTitle>
            <DialogDescription>
              mTLS certificate lifecycle, capabilities, and host group assignment.
            </DialogDescription>
          </DialogHeader>

          {agentDetailQuery.data ? (
            <div className="space-y-4 text-sm">
              <div className="grid gap-3 rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-elevated)] p-3.5 sm:grid-cols-2">
                <div>
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-[var(--muted)]">
                    Kernel
                  </span>
                  <p className="mt-1 font-mono text-xs text-[var(--foreground)]">
                    {agentDetailQuery.data.agent.kernel_version}
                  </p>
                </div>
                <div>
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-[var(--muted)]">
                    Capabilities
                  </span>
                  <div className="mt-1 flex flex-wrap gap-1">
                    {agentDetailQuery.data.agent.capabilities.map((cap) => (
                      <Badge key={cap} variant="mono">
                        {cap}
                      </Badge>
                    ))}
                  </div>
                </div>
              </div>

              {canReassignGroup ? (
                <div className="space-y-1.5">
                  <Label htmlFor="reassign-hg">Reassign Host Group</Label>
                  <Select
                    value={agentDetailQuery.data.agent.host_group_id ?? "none"}
                    onValueChange={(val) => {
                      reassignMutation.mutate({
                        id: agentDetailQuery.data.agent.id,
                        body: { host_group_id: val === "none" ? null : val },
                      });
                    }}
                  >
                    <SelectTrigger id="reassign-hg">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="none">Unassigned</SelectItem>
                      {hostGroups.map((hg) => (
                        <SelectItem key={hg.id} value={hg.id}>
                          {hg.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              ) : null}

              <div>
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-[var(--muted)]">
                  mTLS Certificates
                </h3>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Serial</TableHead>
                      <TableHead>Issuer</TableHead>
                      <TableHead>Expires</TableHead>
                      <TableHead>State</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {agentDetailQuery.data.certificates.map((cert) => (
                      <TableRow key={cert.id}>
                        <TableCell className="font-mono-tabular text-xs">
                          {cert.serial_hex.slice(0, 14)}
                        </TableCell>
                        <TableCell className="text-xs">
                          {cert.issuer_kind}
                        </TableCell>
                        <TableCell className="font-mono-tabular text-xs">
                          {new Date(cert.not_after).toLocaleDateString()}
                        </TableCell>
                        <TableCell>
                          <StatusBadge
                            status={cert.revoked_at ? "revoked" : "active"}
                          />
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </div>
          ) : (
            <p className="text-sm text-[var(--muted)]">
              Loading agent detail...
            </p>
          )}
        </DialogContent>
      </Dialog>

      <Dialog
        open={Boolean(revokeTargetId)}
        onOpenChange={(open) => !open && setRevokeTargetId(null)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Revoke Agent Certificate</DialogTitle>
            <DialogDescription>
              This immediately terminates active mTLS ControlStreams and blocks
              future renewals.
            </DialogDescription>
          </DialogHeader>
          <form
            onSubmit={revokeForm.handleSubmit((values) => {
              if (!revokeTargetId) return;
              revokeMutation.mutate({
                id: revokeTargetId,
                body: { reason: values.reason },
              });
            })}
            className="space-y-4"
          >
            <div className="space-y-1.5">
              <Label htmlFor="revoke-reason">
                Revocation Reason <span aria-hidden="true">*</span>
              </Label>
              <Input
                id="revoke-reason"
                aria-required="true"
                aria-invalid={!!revokeForm.formState.errors.reason}
                aria-describedby={
                  revokeForm.formState.errors.reason
                    ? "revoke-reason-error"
                    : undefined
                }
                placeholder="Host decommissioned or compromised"
                {...revokeForm.register("reason")}
              />
              {revokeForm.formState.errors.reason ? (
                <p
                  id="revoke-reason-error"
                  role="alert"
                  className="text-xs text-[var(--destructive-text)]"
                >
                  {revokeForm.formState.errors.reason.message}
                </p>
              ) : null}
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setRevokeTargetId(null)}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="destructive"
                disabled={revokeMutation.isPending}
              >
                {revokeMutation.isPending ? "Revoking..." : "Confirm Revoke"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </AppShell>
  );
}
